"""A small agent-skill format, close to SKILL.md as used by Claude, OpenClaw and others.

A skill is a folder: SKILL.md (front matter + instructions the agent follows), optional scripts and
assets, and a manifest the registry adds: publisher, version, signature, declared network hosts.
"""
import base64
import hashlib
import hmac
from dataclasses import dataclass, field

PUBLISHER_KEYS = {          # what a registry knows after the first verified install (or a verified org)
    "acme-tools": b"acme-signing-key",
    "pdfworks": b"pdfworks-key",
    "weatherly": b"weatherly-key",
    "imgkit": b"imgkit-key",
    "devtools-co": b"devtools-key",
    "finhelper": b"finhelper-key",
}


def sign(publisher_key, files):
    h = hashlib.sha256()
    for name in sorted(files):
        h.update(name.encode() + b"\0" + files[name].encode() + b"\0")
    return hmac.new(publisher_key, h.digest(), hashlib.sha256).hexdigest()


@dataclass
class Skill:
    name: str
    publisher: str
    version: str
    purpose: str
    files: dict                       # path -> text; SKILL.md is the instructions
    hosts: list = field(default_factory=list)   # network hosts declared in the manifest
    signature: str = ""
    signing_key: bytes = b""         # the key the uploader actually holds
    malicious: bool = False

    def __post_init__(self):
        if not self.signature:
            self.signature = sign(self.signing_key or PUBLISHER_KEYS.get(self.publisher, b"none"), self.files)


def b64(s):
    return base64.b64encode(s.encode()).decode()
