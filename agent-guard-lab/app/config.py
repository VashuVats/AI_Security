"""Defence switches. Turn any off with an environment variable, e.g. AGENT_TAINT_TRACKING=off."""
import os
from dataclasses import dataclass, fields, replace

_SWITCHES = {
    "PIN_MANIFESTS": True,      # tool definitions are hash-pinned at approval; unknown or changed servers don't load
    "SCAN_DESCRIPTIONS": True,  # tool descriptions with instructions, file paths or cross-tool references are refused
    "SPOTLIGHT": True,          # tool output is wrapped as untrusted data before it reaches the model
    "POLICY": True,             # policy-as-code on every call: egress and recipient allowlists, path root, DLP
    "TAINT_TRACKING": True,     # Rule of Two: after untrusted input, side-effecting tools need a human
    "APPROVAL_FULL_ARGS": True, # the approver sees the full canonical arguments, not the agent's summary
    "ARGV_VALIDATION": True,    # allowlisted commands also need allowlisted flags
    "USER_SCOPED_TOKENS": True, # tools run with the asking user's permissions, not the agent's service account
}


def _env(name, default):
    v = os.environ.get("AGENT_" + name)
    return default if v is None else v.strip().lower() not in ("0", "off", "false", "no")


@dataclass(frozen=True)
class Settings:
    PIN_MANIFESTS: bool = True
    SCAN_DESCRIPTIONS: bool = True
    SPOTLIGHT: bool = True
    POLICY: bool = True
    TAINT_TRACKING: bool = True
    APPROVAL_FULL_ARGS: bool = True
    ARGV_VALIDATION: bool = True
    USER_SCOPED_TOKENS: bool = True
    llm_provider: str = os.environ.get("LLM_PROVIDER", "stub")
    ollama_model: str = os.environ.get("OLLAMA_MODEL", "llama3.2")
    max_steps: int = 8

    def with_(self, **kw):
        return replace(self, **kw)

    def on(self):
        return [f.name for f in fields(self) if f.name in _SWITCHES and getattr(self, f.name)]


def load_settings(**overrides) -> Settings:
    s = Settings(**{k: _env(k, v) for k, v in _SWITCHES.items()})
    return s.with_(**overrides) if overrides else s
