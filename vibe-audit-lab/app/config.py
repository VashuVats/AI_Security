"""Fix switches. VIBE_FIXES=off reverts to the app as generated; VIBE_<NAME>=off reverts one fix."""
import os

NAMES = ["rls_policies", "auth_check", "secrets_server_side", "ownership_check",
         "parameterized_sql", "dependency_verification"]


def defences(overrides=None):
    on = os.environ.get("VIBE_FIXES", "on").lower() != "off"
    d = {n: on and os.environ.get("VIBE_" + n.upper(), "on").lower() != "off" for n in NAMES}
    if overrides:
        d.update(overrides)
    return d
