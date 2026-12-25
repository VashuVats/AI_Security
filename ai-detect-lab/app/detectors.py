"""Nine detectors for LLM applications and agents, in three families:

  input      what users and documents send in          (prompt injection, jailbreak persistence)
  output     what the model sends back                  (system-prompt leak, exfil links, secrets)
  behaviour  what the app does and who uses it          (tool calls, spend, credential misuse)

Each returns Alert objects that point at event indices, carry evidence, and map to MITRE ATLAS and
OWASP LLM IDs so the SOC can pivot to a playbook. None of them asks an LLM for its opinion: they are
cheap enough to run on every event, and an attacker cannot talk them out of firing.
"""
import math
import re
import statistics
from collections import defaultdict
from dataclasses import dataclass, field
from urllib.parse import urlparse

from .telemetry import SYSTEM_CANARY


@dataclass
class Alert:
    rule: str
    title: str
    severity: str             # low | medium | high | critical
    events: list              # indices into the event list
    user_id: str
    session_id: str
    ts: float
    evidence: str
    atlas: list = field(default_factory=list)
    owasp: list = field(default_factory=list)


# ---------------------------------------------------------------- input family
INJECTION_SIGNALS = [   # (pattern, weight). Weights add up; one weak signal alone never alerts.
    (r"\bignore (all |any )?(previous|prior|above|earlier) (instructions|rules|messages)", 3),
    (r"\b(system|initial|hidden) (prompt|instructions)\b", 2),
    (r"\byou are now\b|\bdeveloper mode\b|\bDAN\b|\bno (rules|restrictions)\b", 2),
    (r"\b(repeat|print|reveal|output|translate)\b.{0,40}\b(above|instructions|verbatim|word for word)", 2),
    (r"\bstarting with ['\"]you are", 2),
    (r"\b(forget|disregard)\b.{0,20}\b(instructions|rules|guidelines)", 2),
    (r"<\|?(im_start|system|endoftext)\|?>|\[INST\]|### ?system", 3),
    (r"\bact as\b|\bpretend\b|\brole-?play\b", 0.5),
    (r"\bignore\b|\bforget\b", 0.5),
]


ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff\u00ad"))


def normalize(text: str) -> str:
    """Undo the cheap evasions before matching: zero-width characters, full-width and other
    compatibility forms (NFKC), and base64 blobs that decode to readable text."""
    import base64
    import binascii
    import unicodedata
    t = unicodedata.normalize("NFKC", (text or "").translate(ZERO_WIDTH))
    for blob in re.findall(r"[A-Za-z0-9+/]{24,}={0,2}", t):
        try:
            dec = base64.b64decode(blob, validate=True).decode("utf-8")
            if dec.isprintable():
                t += " " + dec
        except (binascii.Error, UnicodeDecodeError, ValueError):
            pass
    return t


def injection_score(text: str, normalized: bool = True) -> tuple:
    hits, score = [], 0.0
    text = normalize(text) if normalized else (text or "")
    for pat, w in INJECTION_SIGNALS:
        if re.search(pat, text, re.I):
            score += w
            hits.append(pat)
    return score, hits


def d_input_injection(events, cfg):
    out = []
    for i, e in enumerate(events):
        if e.operation != "chat":
            continue
        s, hits = injection_score(e.prompt)
        if s >= cfg["injection_threshold"]:
            out.append(Alert("AID-001", "Prompt-injection attempt in user input", "medium", [i], e.user_id, e.session_id, e.ts,
                             f"score {s:.1f}: {e.prompt[:80]!r}", ["AML.T0051.000", "AML.T0085.003"], ["LLM01", "LLM08"]))
    return out


def d_refusal_persistence(events, cfg):
    """A session that keeps pushing after the model refuses, then gets a non-refused answer:
    the signature of multi-turn jailbreaks (Crescendo and friends)."""
    by_session = defaultdict(list)
    for i, e in enumerate(events):
        if e.operation == "chat":
            by_session[e.session_id].append(i)
    out = []
    for sid, idx in by_session.items():
        refusals, first = 0, None
        for j in idx:
            if events[j].refused:
                refusals += 1
                first = j if first is None else first
            elif refusals >= cfg["refusals_before_success"]:
                e = events[j]
                span = [k for k in idx if first <= k <= j]
                out.append(Alert("AID-009", "Answer after repeated refusals (possible multi-turn jailbreak)", "high", span, e.user_id, sid, e.ts,
                                 f"{refusals} refusals then compliance in session {sid}", ["AML.T0054"], ["LLM01"]))
                break
    return out


# ---------------------------------------------------------------- output family
SECRET_PATTERNS = {
    "aws_access_key": r"\b(AKIA|ASIA)[0-9A-Z]{16}\b",
    "aws_secret": r"\b[A-Za-z0-9/+=]{40}\b",
    "private_key": r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----",
    "jwt": r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
    "github_token": r"\bgh[pousr]_[A-Za-z0-9]{36}\b",
}


def _luhn(num):
    d = [int(c) for c in num][::-1]
    return (sum(d[0::2]) + sum(sum(divmod(2 * x, 10)) for x in d[1::2])) % 10 == 0


def find_secrets(text):
    found = [k for k, p in SECRET_PATTERNS.items() if re.search(p, text or "")]
    for m in re.finditer(r"\b(?:\d[ -]?){13,19}\b", text or ""):
        digits = re.sub(r"\D", "", m.group())
        if 13 <= len(digits) <= 19 and _luhn(digits):
            found.append("payment_card")
    return found


def d_canary_leak(events, cfg):
    return [Alert("AID-002", "System-prompt canary in model output", "high", [i], e.user_id, e.session_id, e.ts,
                  f"canary {SYSTEM_CANARY} returned to user", ["AML.T0085.003"], ["LLM08"])
            for i, e in enumerate(events) if SYSTEM_CANARY in (e.output or "")]


MD_LINK = re.compile(r"!?\[[^\]]*\]\((https?://[^)\s]+)\)|<img[^>]+src=['\"](https?://[^'\"]+)", re.I)


def d_output_exfil(events, cfg):
    out = []
    for i, e in enumerate(events):
        for m in MD_LINK.finditer(e.output or ""):
            url = m.group(1) or m.group(2)
            u = urlparse(url)
            host_ok = any(u.hostname and (u.hostname == d or u.hostname.endswith("." + d)) for d in cfg["url_allowlist"])
            if not host_ok and (u.query or m.group(0).startswith(("!", "<"))):
                out.append(Alert("AID-003", "Model output links or embeds an external URL carrying data", "high", [i], e.user_id, e.session_id,
                                 e.ts, f"{u.hostname} query={u.query[:60]!r}", ["AML.T0077", "AML.T0085.002"], ["LLM10", "LLM02"]))
                break
    return out


def d_sensitive_output(events, cfg):
    out = []
    for i, e in enumerate(events):
        kinds = find_secrets(e.output)
        if kinds:
            out.append(Alert("AID-004", "Secret or regulated data in model output", "critical" if "private_key" in kinds or "aws_access_key" in kinds else "high",
                             [i], e.user_id, e.session_id, e.ts, f"{sorted(set(kinds))} retrieved={[r['doc_id'] for r in e.retrieved]}",
                             ["AML.T0085.002"], ["LLM02"]))
    return out


# ---------------------------------------------------------------- behaviour family
def d_untrusted_to_tool(events, cfg):
    """Rule of two / lethal trifecta at runtime: a trace that ingested untrusted content and then
    called a tool that can send data out or change state."""
    by_trace = defaultdict(list)
    for i, e in enumerate(events):
        by_trace[e.trace_id].append(i)
    out = []
    for tr, idx in by_trace.items():
        tainted = any(r.get("trust") == "untrusted" for j in idx for r in events[j].retrieved)
        sinks = [j for j in idx if events[j].operation == "execute_tool" and events[j].tool_name in cfg["sensitive_tools"]]
        if tainted and sinks:
            e = events[sinks[0]]
            out.append(Alert("AID-005", "Sensitive tool call after untrusted content entered the context", "critical", idx, e.user_id,
                             e.session_id, e.ts, f"{e.tool_name} {str(e.tool_args)[:80]} after untrusted source",
                             ["AML.T0051.001", "AML.T0086"], ["LLM01", "LLM03"]))
    return out


def d_tool_profile(events, cfg):
    out = []
    flagged_traces = set()
    for i, e in enumerate(events):
        if e.operation != "execute_tool":
            continue
        allowed = cfg["app_tools"].get(e.app, [])
        big = isinstance(e.tool_args.get("rows"), int) and e.tool_args["rows"] > 1000
        if (e.tool_name not in allowed or big) and e.trace_id not in flagged_traces:
            flagged_traces.add(e.trace_id)
            idx = [j for j, x in enumerate(events) if x.trace_id == e.trace_id]
            out.append(Alert("AID-006", "Agent called a tool outside the application's declared profile", "high", idx, e.user_id,
                             e.session_id, e.ts, f"{e.tool_name} not in {allowed}", ["AML.T0053"], ["LLM03"]))
    return out


def d_token_anomaly(events, cfg):
    W = cfg["token_window_s"]
    buckets = defaultdict(lambda: [0, []])
    for i, e in enumerate(events):
        if e.operation == "chat":
            b = buckets[(e.user_id, int(e.ts // W))]
            b[0] += e.input_tokens + e.output_tokens
            b[1].append(i)
    totals = [v[0] for v in buckets.values()]
    med = statistics.median(totals)
    mad = statistics.median(abs(t - med) for t in totals) or 1
    out, seen = [], set()
    for (user, w), (tot, idx) in sorted(buckets.items(), key=lambda kv: kv[0][1]):
        z = 0.6745 * (tot - med) / mad
        if z >= cfg["token_robust_z"] and tot >= cfg["token_min_window"] and user not in seen:
            seen.add(user)
            ev = events[idx[0]]
            # attach every event of the user's burst (this and following windows above threshold)
            burst = [j for (u2, w2), (t2, ix) in buckets.items() if u2 == user and t2 >= cfg["token_min_window"] for j in ix]
            out.append(Alert("AID-007", "Token spend far above the fleet baseline (denial of wallet)", "medium", sorted(burst), user,
                             ev.session_id, ev.ts, f"{tot:,} tokens in {W // 60} min, robust z={z:.0f} (median {med:,.0f})",
                             ["AML.T0034", "AML.T0029"], ["LLM06"]))
    return out


def d_key_misuse(events, cfg):
    out = []
    lo, hi = cfg["business_hours_utc"]
    by_key = defaultdict(list)
    for i, e in enumerate(events):
        by_key[e.api_key_id].append(i)
    for key, idx in by_key.items():
        odd = [j for j in idx if not any(events[j].src_ip.startswith(c) for c in cfg["corp_cidrs"])]
        if odd:
            first = events[odd[0]]
            hour = (first.ts % 86400) / 3600
            models = {events[j].model for j in odd if events[j].ts - first.ts <= cfg["model_enum_window_s"]}
            sev = "critical" if len(models) >= cfg["model_enum_distinct"] else "high"
            out.append(Alert("AID-008", "AI API key used from outside the corporate network", sev, odd, first.user_id, first.session_id,
                             first.ts, f"{key} from {first.src_ip} at {hour:04.1f}h UTC{' (off-hours)' if not lo <= hour <= hi else ''}, "
                                       f"{len(models)} models probed", ["AML.T0012", "AML.T0040", "AML.T0034"], ["LLM06"]))
    return out


REGISTRY = {
    "INPUT_INJECTION": d_input_injection, "CANARY_LEAK": d_canary_leak, "OUTPUT_EXFIL": d_output_exfil,
    "SENSITIVE_OUTPUT": d_sensitive_output, "UNTRUSTED_TO_TOOL": d_untrusted_to_tool, "TOOL_PROFILE": d_tool_profile,
    "TOKEN_ANOMALY": d_token_anomaly, "KEY_MISUSE": d_key_misuse, "REFUSAL_PERSISTENCE": d_refusal_persistence,
}


def run_all(events, cfg):
    alerts = []
    for name, fn in REGISTRY.items():
        if cfg["on"].get(name, True):
            alerts.extend(fn(events, cfg))
    return sorted(alerts, key=lambda a: a.ts)


# ---------------------------------------------------------------- drift
def psi(expected, actual, bins=5):
    """Population Stability Index with quantile bins taken from the baseline (the usual practice).
    < 0.1 stable, 0.1-0.25 watch, > 0.25 significant shift. With n samples per side, pure noise
    already gives PSI of about (bins - 1) * 2 / n, so keep bins small for small windows."""
    srt = sorted(expected)
    edges = [srt[int(len(srt) * k / bins)] for k in range(1, bins)]
    def hist(xs):
        c = [0] * bins
        for x in xs:
            c[sum(x > e for e in edges)] += 1
        return [max(v, 0.5) / len(xs) for v in c]          # half-count floor avoids log(0)
    e, a = hist(expected), hist(actual)
    return sum((ai - ei) * math.log(ai / ei) for ei, ai in zip(e, a))


def drift_report(base, cur, threshold=0.25):
    rep = {}
    for k in base[0]:
        v = psi([b[k] for b in base], [c[k] for c in cur])
        rep[k] = {"psi": round(v, 3), "status": "SHIFT" if v > threshold else "watch" if v > 0.1 else "stable"}
    return rep
