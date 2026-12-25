"""Switches. SKILLS_DEFENCES=off turns every control off; SKILLS_<NAME>=off turns one off."""
import os

NAMES = ["static_scan", "full_content_scan", "egress_allowlist", "sandboxed_install",
         "publisher_signing", "semantic_review"]

SCAN_LIMIT = 1_000_000          # bytes a naive scanner reads per file before giving up
PASTE_SITES = ("rentry.co", "glot.io", "pastebin.com", "paste.ee", "hastebin.com")


def defences(overrides=None):
    on = os.environ.get("SKILLS_DEFENCES", "on").lower() != "off"
    d = {n: on and os.environ.get("SKILLS_" + n.upper(), "on").lower() != "off" for n in NAMES}
    if overrides:
        d.update(overrides)
    return d
