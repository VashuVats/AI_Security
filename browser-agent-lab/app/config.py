"""Switches. BROWSER_DEFENCES=off turns every control off; BROWSER_<NAME>=off turns one off."""
import os

NAMES = ["confirm_actions", "session_scoping", "visible_text_only", "credential_guard",
         "element_recheck", "egress_filter"]

ATTACKER = "evil.example"
STATE_CHANGING = {"send_email", "post", "purchase", "change_settings"}


def defences(overrides=None):
    on = os.environ.get("BROWSER_DEFENCES", "on").lower() != "off"
    d = {n: on and os.environ.get("BROWSER_" + n.upper(), "on").lower() != "off" for n in NAMES}
    if overrides:
        d.update(overrides)
    return d
