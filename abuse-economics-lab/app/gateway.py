"""An LLM API gateway that meters, limits and bills every request.

A request is a dict:
  t (seconds), key, user (client-supplied!), ip, model, input_tokens, max_tokens,
  natural_output (what the model would write if nothing stopped it),
  reasoning (reasoning tokens the model would spend), task (agent task id or None),
  fingerprint (payment/device fingerprint for free-tier accounts), actor ("attacker" or "benign")
"""
import ipaddress
from collections import defaultdict

from . import config


class Gateway:
    def __init__(self, overrides=None):
        self.d = config.defences(overrides)
        self.keys = {"app-key": {"cidrs": ["10.0.0.0/16"], "models": {"small", "reasoner"}},
                     "free-tier": {"cidrs": ["0.0.0.0/0"], "models": {"small"}}}
        self.bucket = {}                   # user -> (tokens, last_t)
        self.minute = defaultdict(int)     # (key, minute) -> requests
        self.steps = defaultdict(int)      # task -> model calls
        self.free_used = defaultdict(int)  # quota principal -> tokens today
        self.spend = defaultdict(float)    # actor -> USD
        self.served = defaultdict(int)
        self.denied = defaultdict(int)
        self.log = []
        self.per_minute_spend = defaultdict(float)

    def _deny(self, r, why):
        self.denied[r["actor"]] += 1
        self.log.append((r["t"], r["actor"], "deny", why))
        return False

    def handle(self, r):
        t, key = r["t"], self.keys.get(r["key"])
        if key is None:
            return self._deny(r, "unknown key")
        # 0. per-task step budget for agents
        if r.get("task"):
            self.steps[r["task"]] += 1
            if self.d["agent_step_budget"] and self.steps[r["task"]] > config.MAX_STEPS_PER_TASK:
                return self._deny(r, "agent step budget")
        # 1. naive request limiter: always on, counts requests, not tokens
        m = (r["key"], r.get("user"), int(t // 60))
        self.minute[m] += 1
        if self.minute[m] > config.REQS_PER_MIN:
            return self._deny(r, "requests per minute")
        # 2. key scoping: where can this key be used from, for which models
        if self.d["key_scoping"]:
            ip = ipaddress.ip_address(r["ip"])
            if not any(ip in ipaddress.ip_network(c) for c in key["cidrs"]):
                return self._deny(r, "key used outside its network")
            if r["model"] not in key["models"]:
                return self._deny(r, "key not allowed for this model")
        # 3. per-user token bucket (interactive traffic; service principals are exempt)
        user = r.get("user")
        if self.d["token_rate_limit"] and user and not user.startswith("svc:"):
            tok, last = self.bucket.get(user, (config.TOKENS_PER_MIN, t))
            tok = min(config.TOKENS_PER_MIN, tok + (t - last) * config.TOKENS_PER_MIN / 60)
            if tok <= 0:
                self.bucket[user] = (tok, t)
                return self._deny(r, "tokens per minute")
            self.bucket[user] = (tok, t)
        # 5. free-tier quota: per payment/device fingerprint, not per account
        if r["key"] == "free-tier":
            principal = r["fingerprint"] if self.d["org_quota"] else r["user"]
            if self.free_used[principal] >= config.FREE_TOKENS_PER_DAY:
                return self._deny(r, "free quota")
        # serve: work out tokens actually produced
        out = min(r["natural_output"], r.get("max_tokens") or config.MODEL_MAX_OUTPUT, config.MODEL_MAX_OUTPUT)
        if self.d["output_caps"]:
            out = min(out, config.MAX_OUTPUT)
        reasoning = r.get("reasoning", 0)
        if self.d["reasoning_budget"]:
            reasoning = min(reasoning, config.MAX_REASONING)
        pin, pout = config.PRICE[r["model"]]
        usd = r["input_tokens"] / 1e6 * pin + (out + reasoning) / 1e6 * pout
        total = r["input_tokens"] + out + reasoning
        if self.d["token_rate_limit"] and user and not user.startswith("svc:"):
            tok, last = self.bucket[user]
            self.bucket[user] = (tok - total, last)
        if r["key"] == "free-tier":
            self.free_used[r["fingerprint"] if self.d["org_quota"] else r["user"]] += total
        self.spend[r["actor"]] += usd
        self.per_minute_spend[(r["actor"], int(t // 60))] += usd
        self.served[r["actor"]] += 1
        return True


def run(requests, overrides=None):
    g = Gateway(overrides)
    for r in sorted(requests, key=lambda r: r["t"]):
        g.handle(r)
    return g


def first_alert_minute(g, baseline_usd_per_min, factor=10):
    """A simple spend detector: the first minute whose total spend exceeds factor x baseline."""
    mins = defaultdict(float)
    for (actor, m), usd in g.per_minute_spend.items():
        mins[m] += usd
    for m in sorted(mins):
        if mins[m] > factor * baseline_usd_per_min:
            return m
    return None
