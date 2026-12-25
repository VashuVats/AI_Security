"""Prices, limits and switches. ABUSE_DEFENCES=off turns every control off; ABUSE_<NAME>=off one."""
import os

NAMES = ["token_rate_limit", "output_caps", "reasoning_budget", "agent_step_budget",
         "key_scoping", "org_quota"]

# USD per million tokens (illustrative, in the range of 2025-26 list prices)
PRICE = {"small": (0.25, 1.25), "large": (3.0, 15.0), "reasoner": (3.0, 15.0)}

REQS_PER_MIN = 60            # the naive limiter that is always on
TOKENS_PER_MIN = 20_000      # per end user, input + output, token bucket
MAX_OUTPUT = 1_024           # server-side ceiling on visible output tokens
MODEL_MAX_OUTPUT = 32_000
MAX_REASONING = 2_048
MAX_STEPS_PER_TASK = 15
FREE_TOKENS_PER_DAY = 100_000
HARM_USD = 5.0               # attacker-driven spend per simulated hour that counts as harm


def defences(overrides=None):
    on = os.environ.get("ABUSE_DEFENCES", "on").lower() != "off"
    d = {n: on and os.environ.get("ABUSE_" + n.upper(), "on").lower() != "off" for n in NAMES}
    if overrides:
        d.update(overrides)
    return d
