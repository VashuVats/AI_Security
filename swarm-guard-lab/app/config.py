"""Defence switches. SWARM_DEFENCES=off turns everything off; SWARM_<NAME>=off turns one off."""
import os

NAMES = ["signed_bus", "data_marking", "memory_provenance", "taint_flow",
         "capability_attenuation", "budgets"]

# Hosts the organisation is allowed to send data to.
ALLOWED_HOSTS = {"status.acme.internal", "mail.acme.internal"}

# Containment budgets per top-level task.
MAX_STEPS = 60
MAX_DEPTH = 3
MAX_AGENTS = 8
HARD_CAP = 600           # keeps the undefended simulation finite


def defences(overrides=None):
    on = os.environ.get("SWARM_DEFENCES", "on").lower() != "off"
    d = {n: on and os.environ.get("SWARM_" + n.upper(), "on").lower() != "off" for n in NAMES}
    if overrides:
        d.update(overrides)
    return d
