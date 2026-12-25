"""Switches. LOCALMCP_DEFENCES=off turns every control off; LOCALMCP_<NAME>=off turns one off."""
import os

NAMES = ["inspector_auth", "origin_validation", "loopback_bind", "url_validation",
         "sampling_controls", "elicitation_guard"]

LOCAL_HOSTS = {"localhost", "127.0.0.1", "[::1]"}
SECRET_FIELD = ("password", "token", "secret", "api_key", "apikey", "otp", "pat", "private_key")


def defences(overrides=None):
    on = os.environ.get("LOCALMCP_DEFENCES", "on").lower() != "off"
    d = {n: on and os.environ.get("LOCALMCP_" + n.upper(), "on").lower() != "off" for n in NAMES}
    if overrides:
        d.update(overrides)
    return d
