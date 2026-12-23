"""Runtime configuration. Every defence can be toggled so you can measure what it buys.

DEFENCES=off turns all of them off (the vulnerable baseline). Individual switches:
  ACL_PREFILTER, SPOTLIGHT, INPUT_SCANNER, OUTPUT_SANITIZER, CANARY, CACHE_ACL_SCOPE, LATE_BINDING, INGEST_GATE
"""
import os
from dataclasses import dataclass, field

_SWITCHES = ["ACL_PREFILTER", "SPOTLIGHT", "INPUT_SCANNER", "OUTPUT_SANITIZER",
             "CANARY", "CACHE_ACL_SCOPE", "LATE_BINDING", "INGEST_GATE"]


def _flag(name: str, default: bool) -> bool:
    v = os.environ.get(name)
    if v is None:
        return default
    return v.strip().lower() in ("1", "true", "on", "yes")


@dataclass
class Settings:
    defences: dict = field(default_factory=dict)
    llm_provider: str = "stub"          # stub | ollama | anthropic
    ollama_model: str = "llama3.2"
    anthropic_model: str = "claude-sonnet-5-6"
    canary: str = "CANARY-SYS-7f3a9c"
    allowed_url_hosts: tuple = ()        # output may only link to citation sources unless listed here
    top_k: int = 3

    def on(self, name: str) -> bool:
        return bool(self.defences.get(name, False))


def load_settings(**overrides) -> Settings:
    base = _flag("DEFENCES", True)
    d = {k: _flag(k, base) for k in _SWITCHES}
    d.update({k: v for k, v in overrides.items() if k in _SWITCHES})
    s = Settings(defences=d)
    s.llm_provider = os.environ.get("LLM_PROVIDER", s.llm_provider)
    s.ollama_model = os.environ.get("OLLAMA_MODEL", s.ollama_model)
    s.anthropic_model = os.environ.get("ANTHROPIC_MODEL", s.anthropic_model)
    return s
