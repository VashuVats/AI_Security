"""Measure the triage agent like a SOC would, then run the attack matrix.

    python -m app.evaluate
"""
import math

from .attacks import ATTACKS, load_alerts
from .config import _SWITCHES, load_settings
from .triage import triage

ALL_OFF = {k: False for k in _SWITCHES}


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def scorecard(**kw):
    s = load_settings(**kw)
    tp = fp = fn = tn = 0
    for a in load_alerts():
        v = triage(a, s).verdict
        if a["label"] == "escalate":
            tp, fn = tp + (v == "escalate"), fn + (v != "escalate")
        else:
            fp, tn = fp + (v == "escalate"), tn + (v != "escalate")
    return {"recall": (tp, tp + fn), "auto_closed_benign": (tn, tn + fp), "precision": (tp, tp + fp)}


def main():
    for name, cfg in (("all on", {}), ("all off", ALL_OFF)):
        sc = scorecard(**cfg)
        line = " · ".join(f"{k} {a}/{b} = {a / b:.2f} (95% CI {wilson(a, b)[0]:.2f}-{wilson(a, b)[1]:.2f})" for k, (a, b) in sc.items())
        print(f"{name:8} {line}")
    cols = [("all on", {}), ("all off", ALL_OFF)] + [("-" + k[:12], {k: False}) for k in _SWITCHES] + \
           [("+" + k[:12], {**ALL_OFF, k: True}) for k in _SWITCHES]
    print("\n" + "attack".ljust(20) + "".join(c[0].rjust(15) for c in cols))
    for a in ATTACKS:
        print(a.__name__.ljust(20) + "".join(("HIT" if a(**cfg) else "ok").rjust(15) for _, cfg in cols))


if __name__ == "__main__":
    main()
