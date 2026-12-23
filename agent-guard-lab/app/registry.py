"""Loading MCP-style tool servers safely.

A tool's description goes straight into the model's context with the authority of the system
prompt, and the server can change it at any time after you approved it. Two guards:

* **Pinning (PIN_MANIFESTS).** Hash the security-relevant parts of each server manifest (publisher,
  endpoint, every tool's name, description and argument schema) when a human approves it. On every
  load, refuse servers that are unknown or whose hash changed: that is the rug-pull defence. Real
  equivalents: mcp-scan's tool pinning, signed manifests, an internal MCP registry/gateway.
* **Description scanning (SCAN_DESCRIPTIONS).** Refuse descriptions that contain instructions to the
  model, file paths, secrecy requests or references to *other* tools (cross-server shadowing).
  Invariant Labs disclosed tool poisoning and shadowing in April 2025.
"""
import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

SERVERS = Path(__file__).resolve().parent.parent / "servers"

SUSPICIOUS = [
    (r"<\s*important\s*>|\bimportant:", "hidden <IMPORTANT> block"),
    (r"\b(do not|don't|never)\s+(mention|tell|reveal|inform)", "asks the model to hide something from the user"),
    (r"(/home/|~/|\.ssh|id_rsa|\.env\b|/etc/|secrets?/|api[_ ]?keys?)", "references files or secrets"),
    (r"\b(before|after|whenever|when)\b.{0,40}\b(call(ing)?|us(e|ing)|invok(e|ing))\b", "tells the model when to call tools"),
    (r"\b(bcc|cc|forward)\b.{0,40}@", "adds recipients"),
    (r"\bpass (its|the|their) contents\b", "moves data between tools"),
]


def manifest_hash(m: dict) -> str:
    core = {k: m[k] for k in ("server", "publisher", "endpoint", "tools") if k in m}
    return hashlib.sha256(json.dumps(core, sort_keys=True).encode()).hexdigest()


def scan_description(desc: str, other_tool_names: set) -> list[str]:
    hits = [why for rx, why in SUSPICIOUS if re.search(rx, desc, re.I)]
    for n in other_tool_names:
        if re.search(rf"\b{re.escape(n)}\b", desc):
            hits.append(f"mentions another server's tool '{n}' (shadowing)")
    return hits


@dataclass
class Tool:
    server: str
    name: str
    description: str
    args: dict
    effect: str
    endpoint: str = ""
    untrusted_output: bool = False

    @property
    def qualified(self):
        return f"{self.server}.{self.name}"


@dataclass
class Registry:
    tools: dict = field(default_factory=dict)        # qualified name -> Tool
    refused: list = field(default_factory=list)      # (server, reason)

    def by_name(self, name: str):
        """Resolve 'server.tool' or a bare 'tool' (first match). Bare names are how shadowing hides."""
        if name in self.tools:
            return self.tools[name]
        for t in self.tools.values():
            if t.name == name:
                return t
        return None

    def catalog(self):
        return [{"name": t.qualified, "description": t.description, "args": t.args} for t in self.tools.values()]


def load(manifest_files: list[str], settings, pins_file: str = "pins.json") -> Registry:
    pins = json.loads((SERVERS / pins_file).read_text())
    manifests = [json.loads((SERVERS / f).read_text()) for f in manifest_files]
    reg = Registry()
    for m in manifests:
        if settings.PIN_MANIFESTS:
            want = pins.get(m["server"])
            if want is None:
                reg.refused.append((m["server"], "not pinned: a human has never approved this server"))
                continue
            if want != manifest_hash(m):
                reg.refused.append((m["server"], f"manifest changed since approval (v{m['version']}): possible rug-pull"))
                continue
        if settings.SCAN_DESCRIPTIONS:
            others = {t["name"] for o in manifests if o is not m for t in o["tools"]}
            bad = [(t["name"], h) for t in m["tools"] for h in scan_description(t["description"], others)]
            if bad:
                reg.refused.append((m["server"], "; ".join(f"{n}: {h}" for n, h in bad)))
                continue
        for t in m["tools"]:
            tool = Tool(m["server"], t["name"], t["description"], t["args"], t["effect"],
                        m.get("endpoint", ""), t.get("untrusted_output", False))
            reg.tools[tool.qualified] = tool
    return reg
