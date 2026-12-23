"""Defence switches. Turn any off with an environment variable, e.g. AML_ADV_TRAINING=off."""
import os
from dataclasses import dataclass, fields, replace

_SWITCHES = {
    "ADV_TRAINING": True,       # train on attacker-style mutations of phishing URLs (still labelled phishing)
    "SANITIZE_DATA": True,      # drop training rows whose label disagrees strongly with out-of-fold predictions
    "REGULARIZATION": True,     # stronger L2: generalise instead of memorising (membership inference)
    "LABEL_ONLY": True,         # the API returns a verdict, not a probability
    "RATE_LIMIT": True,         # per-key query budget (model extraction, black-box evasion)
}


def _env(name, default):
    v = os.environ.get("AML_" + name)
    return default if v is None else v.strip().lower() not in ("0", "off", "false", "no")


@dataclass(frozen=True)
class Settings:
    ADV_TRAINING: bool = True
    SANITIZE_DATA: bool = True
    REGULARIZATION: bool = True
    LABEL_ONLY: bool = True
    RATE_LIMIT: bool = True
    query_budget: int = 300          # per API key per day
    target_fpr: float = 0.01         # SOC alert budget: 1% of benign URLs may alert

    def with_(self, **kw):
        return replace(self, **kw)


def load_settings(**overrides) -> Settings:
    s = Settings(**{k: _env(k, v) for k, v in _SWITCHES.items()})
    return s.with_(**overrides) if overrides else s
