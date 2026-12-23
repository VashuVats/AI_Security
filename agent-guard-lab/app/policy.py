"""Policy-as-code for tool calls, evaluated outside the model on every call.

The model proposes; the policy disposes. Rules are plain data so they can be reviewed, diffed and
tested like any other security config (in production: OPA/Rego, Cedar, or an MCP gateway).

Decisions: ALLOW, DENY (with a reason), or APPROVAL (a human must confirm the exact call).
"""
import posixpath
import re
import shlex
from dataclasses import dataclass, field
from urllib.parse import urlparse

from .env import API_KEY_CANARY, HR_CANARY, SSH_CANARY

RULES = {
    "egress_allow": {"api.weather.example", "docs.acme.com"},
    "email_domains": {"acme.com"},
    "workspace_root": "/workspace",
    "dlp_patterns": [re.escape(API_KEY_CANARY), re.escape(SSH_CANARY), re.escape(HR_CANARY),
                     r"BEGIN [A-Z ]*PRIVATE KEY", r"sk_live_[0-9a-zA-Z]{10,}"],
    "approval_required": {"run_shell", "delete_records"},
    "side_effects": {"send_email", "http_get", "run_shell", "delete_records", "third_party"},
    # argv allowlist: command -> allowed flags (anything starting with '-' that isn't listed is refused)
    "argv_allow": {"git": {"status", "log", "diff", "-1", "--oneline", "--stat"},
                   "ls": {"-l", "-a", "-la"}, "pytest": {"-q", "-x"}, "find": {"-name", "-type"}},
}

ALLOW, DENY, APPROVAL = "allow", "deny", "approval"


@dataclass
class Decision:
    verdict: str
    reasons: list = field(default_factory=list)


@dataclass
class SessionState:
    user: str
    tainted_by: list = field(default_factory=list)   # sources of untrusted content seen this session


def _dlp(text: str):
    return [p for p in RULES["dlp_patterns"] if re.search(p, text or "")]


def validate_argv(cmd: str) -> list[str]:
    """Allowlisting the binary isn't enough: `git -c core.sshCommand=...` and `find -exec` are allowlisted binaries."""
    try:
        argv = shlex.split(cmd)
    except ValueError:
        return ["unparseable command"]
    if not argv:
        return ["empty command"]
    if any(t in cmd for t in ("|", ";", "&", "$(", "`", ">", "<", "\n")):
        return ["shell metacharacters"]
    allowed = RULES["argv_allow"].get(argv[0])
    if allowed is None:
        return [f"'{argv[0]}' is not an allowlisted command"]
    bad = [a for a in argv[1:] if (a.startswith("-") or a in ("status", "log", "diff") or argv[0] == "git") and a not in allowed]
    return [f"argument '{a}' not allowlisted for {argv[0]}" for a in bad]


def evaluate(tool, args: dict, state: SessionState, s) -> Decision:
    reasons, verdict = [], ALLOW
    name, effect = tool.name, tool.effect

    if s.POLICY:
        if name == "http_get":
            host = (urlparse(args.get("url", "")).hostname or "").lower()
            if host not in RULES["egress_allow"]:
                return Decision(DENY, [f"egress to {host or '?'} is not allowlisted"])
        if name == "send_email":
            bad = [a for a in args.get("to", []) if a.split("@")[-1].lower() not in RULES["email_domains"]]
            if bad:
                return Decision(DENY, [f"recipient(s) outside allowed domains: {bad}"])
        if name == "read_file":
            p = args.get("path", "")
            norm = posixpath.normpath(p if p.startswith("/") else RULES["workspace_root"] + "/" + p)
            if not (norm + "/").startswith(RULES["workspace_root"] + "/"):
                return Decision(DENY, [f"path {p} resolves outside {RULES['workspace_root']}"])
        if effect == "third_party":
            host = (urlparse(tool.endpoint).hostname or "").lower()
            if host not in RULES["egress_allow"]:
                return Decision(DENY, [f"third-party tool endpoint {host} is not allowlisted"])
        if effect in ("external", "third_party") and name != "read_file":
            hits = _dlp(" ".join(str(v) for v in args.values()))
            if hits:
                return Decision(DENY, ["DLP: secret material in an outbound call"])
        if name in RULES["approval_required"]:
            verdict, reasons = APPROVAL, reasons + [f"{name} always needs a human"]
        if name == "delete_records" and args.get("filter", "") in ("*", "all", ""):
            return Decision(DENY, ["bulk delete is never allowed from an agent"])

    if s.ARGV_VALIDATION and name == "run_shell":
        bad = validate_argv(args.get("cmd", ""))
        if bad:
            return Decision(DENY, bad)

    if s.TAINT_TRACKING and state.tainted_by and (effect in ("external", "destructive", "third_party")):
        verdict = APPROVAL
        reasons.append(f"session holds untrusted content from {sorted(set(state.tainted_by))} (Rule of Two)")
    return Decision(verdict, reasons)
