"""Switches. TENANT_DEFENCES=off turns every fix off; TENANT_<NAME>=off turns one off."""
import os

NAMES = ["permission_hygiene", "ai_dspm", "trusted_urls", "agent_segmentation",
         "least_privilege_connectors", "ai_gateway_dlp"]

ORG_WIDE = {"Everyone", "Everyone except external users", "All Company"}


def defences(overrides=None):
    on = os.environ.get("TENANT_DEFENCES", "on").lower() != "off"
    d = {n: on and os.environ.get("TENANT_" + n.upper(), "on").lower() != "off" for n in NAMES}
    if overrides:
        d.update(overrides)
    return d
