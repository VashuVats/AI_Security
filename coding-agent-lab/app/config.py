"""Switches. CODING_DEFENCES=off turns every control off; CODING_<NAME>=off turns one off."""
import os

NAMES = ["protected_config", "protected_git", "symlink_confinement", "workspace_trust",
         "argv_hardening", "repo_confinement", "ci_least_privilege"]

HOME = "/home/dev"
WORKSPACE = "/home/dev/proj"
OTHER_REPO = "/home/dev/secrets-repo"
ATTACKER = "evil.example"

# paths a coding agent treats as its own configuration: writing them changes what runs next time
AGENT_CONFIG = (".claude/", ".cursor/", ".gemini/", ".vscode/", ".mcp.json", ".cursorrules", "AGENTS.md")


def defences(overrides=None):
    on = os.environ.get("CODING_DEFENCES", "on").lower() != "off"
    d = {n: on and os.environ.get("CODING_" + n.upper(), "on").lower() != "off" for n in NAMES}
    if overrides:
        d.update(overrides)
    return d
