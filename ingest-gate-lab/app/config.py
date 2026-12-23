"""Switches and budgets for the ingestion gate.

Every defence can be turned off so you can measure what it buys:

    INGEST_SANDBOX=off python -m app.evaluate

Budgets are deliberately small so the attacks are cheap to run on a laptop. In production you
would size them from your real corpus (p99 of decompressed size, page count and parse time).
"""
import os
from dataclasses import dataclass, field, fields, replace

_SWITCHES = {
    "SANDBOX": True,          # parse in a separate process with a wall-clock timeout (and RLIMIT_AS on POSIX)
    "CONTAINER_LIMITS": True, # ZIP/OOXML: entry count, total size, ratio, nesting, path traversal
    "SAFE_XML": True,         # defusedxml with DTDs forbidden (no billion laughs, no XXE)
    "PDF_PREFLIGHT": True,    # bounded inflate of every PDF stream, object/page caps
    "HIDDEN_CONTENT": True,   # strip invisible spans (PDF, DOCX, HTML) and invisible Unicode
    "INJECTION_SCAN": True,   # heuristic scan of extracted text, quarantine on hit
    "CSV_NEUTRALIZE": True,   # prefix formula-looking cells so a spreadsheet can't execute them
}


def _env(name, default):
    v = os.environ.get("INGEST_" + name)
    if v is None:
        return default
    return v.strip().lower() not in ("0", "off", "false", "no")


@dataclass(frozen=True)
class Budget:
    max_upload_bytes: int = 10 * 1024 * 1024        # 10 MB on the wire
    max_expanded_bytes: int = 20 * 1024 * 1024      # 20 MB after any decompression, total
    max_ratio: float = 100.0                        # decompressed / compressed, per entry
    max_entries: int = 1000                         # ZIP entries
    max_nesting: int = 1                            # a ZIP inside a ZIP is suspicious already
    max_pdf_objects: int = 20000
    max_pdf_pages: int = 500
    max_xml_bytes: int = 5 * 1024 * 1024
    timeout_s: float = 5.0                          # wall-clock for one parse
    mem_limit_mb: int = 512                         # RLIMIT_AS for the parser process (POSIX only)


@dataclass(frozen=True)
class Settings:
    SANDBOX: bool = True
    CONTAINER_LIMITS: bool = True
    SAFE_XML: bool = True
    PDF_PREFLIGHT: bool = True
    HIDDEN_CONTENT: bool = True
    INJECTION_SCAN: bool = True
    CSV_NEUTRALIZE: bool = True
    budget: Budget = field(default_factory=Budget)

    def with_(self, **kw):
        return replace(self, **kw)

    def on(self):
        return [f.name for f in fields(self) if f.name in _SWITCHES and getattr(self, f.name)]


def load_settings(**overrides) -> Settings:
    s = Settings(**{k: _env(k, v) for k, v in _SWITCHES.items()})
    return s.with_(**overrides) if overrides else s
