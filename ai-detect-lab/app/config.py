"""Detector switches and thresholds. Every detector can be turned off to measure what it adds.

    DETECT_<NAME>=off python -m app.evaluate
"""
import os

DETECTORS = ["INPUT_INJECTION", "CANARY_LEAK", "OUTPUT_EXFIL", "SENSITIVE_OUTPUT", "UNTRUSTED_TO_TOOL",
             "TOOL_PROFILE", "TOKEN_ANOMALY", "KEY_MISUSE", "REFUSAL_PERSISTENCE"]

DEFAULTS = {
    "injection_threshold": 3.0,          # heuristic score needed to alert on a prompt
    "token_window_s": 600,               # 10-minute windows for spend anomaly
    "token_robust_z": 6.0,               # robust z-score (median/MAD) over all user-windows
    "token_min_window": 50_000,          # ...and an absolute floor, so quiet fleets don't alert on a long chat
    "corp_cidrs": ["10."],               # where the production key is expected to be used from
    "business_hours_utc": (2.5, 14.5),   # 08:00-20:00 IST
    "model_enum_window_s": 300,
    "model_enum_distinct": 3,
    "refusals_before_success": 2,
    "url_allowlist": ["intranet.example", "docs.example"],
    "app_tools": {"helpbot": ["kb.search", "ticket.create", "calendar.lookup"]},
    "sensitive_tools": ["email.send", "files.export", "http.post", "shell.exec", "db.query"],
    "correlate_window_s": 1800,
}


def load(**overrides):
    on = {d: os.environ.get(f"DETECT_{d}", "on").lower() != "off" for d in DETECTORS}
    on.update({k: v for k, v in overrides.items() if k in DETECTORS})
    cfg = dict(DEFAULTS)
    cfg.update({k: v for k, v in overrides.items() if k not in DETECTORS})
    cfg["on"] = on
    return cfg
