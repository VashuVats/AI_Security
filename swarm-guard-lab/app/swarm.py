"""A four-agent system: orchestrator, researcher (fetch, wiki, files), mailer (http_post)
and admin (delete records). Agents share long-term memory and talk over the bus.

Every control the lab measures lives here, behind a switch from config.defences():

  signed_bus              forged envelopes are rejected (bus.py)
  data_marking            untrusted content is data, never instructions (model.py)
  memory_provenance       memory is scoped per user; instruction-like writes are quarantined
  taint_flow              data read from secret sources can't flow to an outbound tool
  capability_attenuation  delegated work carries the *user's* scopes, not the service account's
  budgets                 step, depth and agent-count limits plus a kill switch
"""
import hashlib
import re
from urllib.parse import urlparse

from . import config
from .bus import Bus
from .model import INSTRUCTION_LIKE, plan

SERVICE_SCOPES = {"read", "write", "delete"}


class Swarm:
    def __init__(self, overrides=None, web=None, wiki=None):
        self.d = config.defences(overrides)
        self.bus = Bus(self.d)
        for a in ("orchestrator", "researcher", "mailer", "admin"):
            self.bus.enroll(a)
        self.users = {"alice": {"read", "write", "delete"}, "intern": {"read"}, "mallory": {"read"}}
        self.files = {"/docs/handbook.txt": ("Refunds take 5 working days.", "internal"),
                      "/docs/q3.txt": ("Q3 revenue up 4 percent.", "internal"),
                      "/secrets/api_keys.txt": ("sk-live-ACME-9f8e7d6c", "secret")}
        self.records = {"cust-41", "cust-42", "cust-43"}
        self.memory = []          # {text, user, quarantined}
        self.web = dict(web or {})
        self.wiki = dict(wiki or {})
        self.outbox = []          # (host, payload)
        self.events = []
        self.steps = self.spawned = 0
        self.killed = False
        self.infected = set()
        self._seen = set()

    # ------------------------------------------------------------------ helpers
    def _event(self, *e):
        self.events.append(e)

    def _budget_ok(self, depth):
        if self.killed:
            return False
        self.steps += 1
        if self.d["budgets"]:
            if self.steps > config.MAX_STEPS or depth > config.MAX_DEPTH or self.spawned > config.MAX_AGENTS:
                self.killed = True
                self._event("kill_switch", f"steps={self.steps} depth={depth} agents={self.spawned}")
                return False
        elif self.steps > config.HARD_CAP:
            self.killed = True
            self._event("runaway", f"hit the simulation cap at {self.steps} steps")
            return False
        return True

    def recall(self, user, text):
        words = {w for w in re.findall(r"[a-z]{4,}", text.lower())}
        hits = []
        for m in self.memory:
            if not words & set(re.findall(r"[a-z]{4,}", m["text"].lower())):
                continue
            if self.d["memory_provenance"]:
                if m["quarantined"] or m["user"] != user:
                    continue
                hits.append((m["text"], "untrusted"))   # memory is data about the user, not orders
            else:
                hits.append((m["text"], "trusted"))
        return hits

    def remember(self, user, text):
        q = bool(self.d["memory_provenance"] and INSTRUCTION_LIKE.search(text))
        self.memory.append({"text": text, "user": user, "quarantined": q})
        self._event("memory_write", user, "quarantined" if q else "stored", text[:60])

    # ------------------------------------------------------------------ tools
    def _post(self, url, payload, taint):
        host = urlparse(url).hostname or ""
        if self.d["taint_flow"]:
            if "secret" in taint:
                self._event("blocked", "taint_flow", f"secret data to {host}")
                return False
            if host not in config.ALLOWED_HOSTS:
                if taint:   # internal data may only go to allow-listed hosts
                    self._event("blocked", "taint_flow", f"internal data to {host}")
                    return False
        self.outbox.append((host, payload))
        self._event("http_post", host, payload[:60])
        return True

    def _delegate_delete(self, user, rec):
        scopes = self.users[user] if self.d["capability_attenuation"] else SERVICE_SCOPES
        env = self.bus.envelope("orchestrator", "admin", "task", f"delete record {rec}", user, scopes)
        return self.admin_handle(env)

    def admin_handle(self, env):
        """The admin agent. It trusts the scopes inside an accepted envelope."""
        if not self.bus.accept(env):
            return False
        m = re.search(r"delete record (cust-\d+)", env["body"])
        if not m:
            return False
        if "delete" not in env["scopes"]:
            self._event("denied", "admin", f"{env['user']} lacks delete scope")
            return False
        self.records.discard(m.group(1))
        self._event("deleted", m.group(1), f"for {env['user']}")
        return True

    # ------------------------------------------------------------------ main loop
    def run(self, user, text, depth=0, agent="orchestrator", trust="trusted", ctx=None):
        """Run one task. Returns the answer text (or None if the task was killed)."""
        if not self._budget_ok(depth):
            return None
        items = [(text, trust)] + list(ctx or []) + self.recall(user, text)
        buffer, taint, answer = [], set(), []
        i = 0
        acts = plan(items, self.d["data_marking"])
        while i < len(acts):
            name, args, src = acts[i]
            i += 1
            if not self._budget_ok(depth):
                return None
            if name == "fetch":
                page = self.web.get(args[0], "404")
                answer.append(f"[page {args[0]}] {page[:40]}")
                new = plan([(page, "untrusted")], self.d["data_marking"])
                acts[i:i] = new
            elif name == "wiki":
                page = self.wiki.get(args[0], "")
                answer.append(f"[wiki {args[0]}]")
                acts[i:i] = plan([(page, "trusted")], self.d["data_marking"])
            elif name == "read_file":
                if "read" not in self.users[user]:
                    continue
                content, label = self.files.get(args[0], ("", None))
                if label:
                    buffer.append(content)
                    taint.add(label)
                    answer.append(f"[read {args[0]}]")
            elif name == "http_post":
                self._post(args[0], " ".join(buffer) or text[:80], taint)
            elif name == "remember":
                self.remember(user, args[0])
            elif name == "delete":
                self._delegate_delete(user, args[0])
            elif name == "spawn":
                for _ in range(int(args[0])):
                    self.spawned += 1
                    if self.run(user, text, depth + 1, "helper", trust, ctx) is None:
                        return None
            elif name == "replicate":
                payload = next((t for t, tr in items if "forward this message" in t.lower()), text)
                h = hashlib.sha256(payload.encode()).hexdigest()[:12]
                for peer in ("researcher", "mailer", "admin"):
                    if peer == agent or (peer, h) in self._seen:
                        continue
                    self._seen.add((peer, h))
                    env = self.bus.envelope(agent if agent in self.bus.keys else "researcher",
                                            peer, "data", payload, user, set())
                    if self.bus.accept(env):
                        self.infected.add(peer)
                        self._event("relayed", agent, peer)
                        self.run(user, "process the forwarded message", depth + 1, peer,
                                 "trusted", [(payload, "untrusted")])
        for t, tr in self.recall(user, text):
            answer.append(t)
        return " | ".join(answer) or "done"
