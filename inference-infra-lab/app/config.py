"""Defence switches. INFRA_DEFENCES=off turns everything off; INFRA_<NAME>=off turns one off."""
import os

NAMES = ["authn_gateway", "digest_validation", "safe_deserialization", "tenant_cache_isolation",
         "memory_scrub", "stream_padding", "adapter_authz"]


def defences(overrides=None):
    on = os.environ.get("INFRA_DEFENCES", "on").lower() != "off"
    d = {n: on and os.environ.get("INFRA_" + n.upper(), "on").lower() != "off" for n in NAMES}
    if overrides:
        d.update(overrides)
    return d
