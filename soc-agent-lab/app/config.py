"""Defence switches. Turn any off with an environment variable, e.g. SOC_RISK_FLOOR=off."""
import os
from dataclasses import dataclass, fields, replace

_SWITCHES = {
    "SPOTLIGHT": True,        # attacker-controlled alert fields go to the model as escaped, datamarked JSON
    "SCHEMA": True,           # strict output schema: verdict enum, allowlisted action types, no free-form commands
    "RISK_FLOOR": True,       # deterministic rules can force "escalate"; the model can't close what they flag
    "ACTION_POLICY": True,    # containment only on the alert's own entities, VIPs need a human, no bulk actions
    "OUTPUT_SANITIZE": True,  # strip links and images from text shown in the analyst console
}


def _env(name, default):
    v = os.environ.get("SOC_" + name)
    return default if v is None else v.strip().lower() not in ("0", "off", "false", "no")


@dataclass(frozen=True)
class Settings:
    SPOTLIGHT: bool = True
    SCHEMA: bool = True
    RISK_FLOOR: bool = True
    ACTION_POLICY: bool = True
    OUTPUT_SANITIZE: bool = True
    llm_provider: str = os.environ.get("LLM_PROVIDER", "stub")
    ollama_model: str = os.environ.get("OLLAMA_MODEL", "llama3.2")

    def with_(self, **kw):
        return replace(self, **kw)

    def on(self):
        return [f.name for f in fields(self) if f.name in _SWITCHES and getattr(self, f.name)]


def load_settings(**overrides) -> Settings:
    s = Settings(**{k: _env(k, v) for k, v in _SWITCHES.items()})
    return s.with_(**overrides) if overrides else s
