"""Switches. FRONTIER_DEFENCES=off turns every control off; FRONTIER_<NAME>=off turns one off."""
import os

NAMES = ["signed_provenance", "robust_aggregation", "evaluate_quantized", "merge_gate",
         "safety_interlock", "trusted_monitoring"]


def defences(overrides=None):
    on = os.environ.get("FRONTIER_DEFENCES", "on").lower() != "off"
    d = {n: on and os.environ.get("FRONTIER_" + n.upper(), "on").lower() != "off" for n in NAMES}
    if overrides:
        d.update(overrides)
    return d
