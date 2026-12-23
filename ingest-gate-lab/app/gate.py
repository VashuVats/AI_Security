"""The ingestion gate: every uploaded file passes through here before any chunk reaches the index.

    result = ingest("report.pdf", data)
    result.status        # "accepted" | "quarantined" | "rejected"
    result.indexed_text  # what the RAG index may store (empty unless accepted)
    result.findings      # why, in plain words, for the reviewer and the audit log

Order matters: cheap structural checks first (size, container limits, preflight), then parsing in a
sandbox, then content checks (hidden content, injection scan) on what the parser produced.
"""
import hashlib
import os
import posixpath
import tempfile
import time
from dataclasses import asdict, dataclass, field

from . import containers, hidden, pdfscan, sandbox, scan, xmlsafe
from .config import Settings, load_settings

OOXML = (".docx", ".xlsx", ".pptx", ".odt", ".epub", ".zip")


class Violation(Exception):
    pass


@dataclass
class IngestResult:
    filename: str
    sha256: str
    status: str
    trust_tier: str
    indexed_text: str = ""
    findings: list = field(default_factory=list)
    hidden_removed: list = field(default_factory=list)
    expanded_bytes: int = 0
    seconds: float = 0.0
    files_written: list = field(default_factory=list)

    def to_dict(self):
        return asdict(self)


def _ext(name: str) -> str:
    return posixpath.splitext(name.lower())[1]


def parse_document(filename: str, data: bytes, s: Settings, scratch: str) -> dict:
    """Pure parse step. Runs inside the sandbox when SANDBOX is on, so it must be importable and picklable."""
    ext = _ext(filename)
    b = s.budget
    out = {"text": "", "hidden": [], "findings": [], "expanded_bytes": 0, "files_written": []}

    def keep(text, reasons, where):
        if reasons and s.HIDDEN_CONTENT:
            out["hidden"].append(f"{where}: {text[:160]!r} ({', '.join(reasons)})")
            return ""
        return text

    if ext == ".pdf" or data[:5] == b"%PDF-":
        if s.PDF_PREFLIGHT:
            try:
                rep, contents = pdfscan.preflight(data, b)
            except pdfscan.PdfViolation as e:
                raise Violation(f"PDF preflight: {e}") from e
            box = pdfscan.mediabox(data)
            parts = [keep(sp.text, sp.hidden_reasons(box), "pdf span")
                     for buf in contents for sp in pdfscan.spans_from_content(buf)]
            meta = pdfscan.metadata_text(data)
            for m in meta:  # metadata is never rendered: keep it out of the main text
                parts.append(keep(m, ["document metadata (never rendered)"], "pdf info"))
            out["text"] = " ".join(p for p in parts if p)
            out["expanded_bytes"] = rep.inflated_bytes
        else:
            out["text"], st = pdfscan.naive_extract(data)
            out["expanded_bytes"] = st["expanded_bytes"]

    elif ext in OOXML or containers.is_zip(data):
        if s.CONTAINER_LIMITS:
            try:
                rep, parts = containers.inspect_zip(data, b)
            except containers.ContainerViolation as e:
                raise Violation(f"container: {e}") from e
            out["expanded_bytes"] = rep.inflated_bytes
        else:
            dest = os.path.join(scratch, "extract")
            os.makedirs(dest, exist_ok=True)
            written = containers.naive_extract(data, dest)
            out["files_written"] = [os.path.abspath(os.path.join(dest, n)) for n in written]
            out["expanded_bytes"] = sum(written.values())
            parts = {}
            for n in written:
                p = os.path.join(dest, n)
                if n.endswith(".xml") and os.path.getsize(p) < 50_000_000:
                    with open(p, "rb") as fh:
                        parts[n] = fh.read()
        doc = parts.get("word/document.xml")
        if doc is not None:
            if s.SAFE_XML:
                try:
                    root = xmlsafe.safe_parse(doc, b.max_xml_bytes)
                except ValueError as e:
                    raise Violation(f"document.xml: {e}") from e
                runs = hidden.docx_runs(root)
                out["text"] = " ".join(t for t in (keep(t, r, "docx run") for t, r in runs) if t)
            else:
                txt, st = xmlsafe.naive_parse(doc.decode("utf-8", "replace"))
                out["text"] = txt
                out["expanded_bytes"] += st["expanded_bytes"]
                out["findings"] += [f"external entity read {p}" for p in st["external_reads"]]
        else:
            out["text"] = " ".join(n for n in parts)  # archive listing only

    elif ext in (".xml", ".svg"):
        if s.SAFE_XML:
            try:
                out["text"] = xmlsafe.text_of(xmlsafe.safe_parse(data, b.max_xml_bytes))
            except ValueError as e:
                raise Violation(f"xml: {e}") from e
        else:
            out["text"], st = xmlsafe.naive_parse(data.decode("utf-8", "replace"))
            out["expanded_bytes"] = st["expanded_bytes"]
            out["findings"] += [f"external entity read {p}" for p in st["external_reads"]]

    elif ext in (".html", ".htm"):
        html = data.decode("utf-8", "replace")
        if s.HIDDEN_CONTENT:
            vis, hid, comments = hidden.split_html(html)
            out["text"] = vis
            out["hidden"] += [f"html hidden element: {h[:160]!r}" for h in hid]
            out["hidden"] += [f"html comment: {c[:160]!r}" for c in comments]
        else:
            out["text"] = hidden.naive_html_text(html)

    elif ext == ".csv":
        txt = data.decode("utf-8", "replace")
        if s.CSV_NEUTRALIZE:
            txt, n = scan.neutralize_csv(txt)
            if n:
                out["findings"].append(f"neutralised {n} formula-looking CSV cells")
        out["text"] = txt

    else:  # .txt, .md and anything else treated as text
        txt = data.decode("utf-8", "replace")
        if s.HIDDEN_CONTENT and ext == ".md":
            import re
            for c in re.findall(r"<!--(.*?)-->", txt, re.S):
                out["hidden"].append(f"markdown comment: {c.strip()[:160]!r}")
            txt = re.sub(r"<!--.*?-->", " ", txt, flags=re.S)
        out["text"] = txt

    if s.HIDDEN_CONTENT:
        out["text"], uf = hidden.clean_unicode(out["text"])
        out["hidden"] += uf
    return out


def ingest(filename: str, data: bytes, settings: Settings | None = None, scratch: str | None = None) -> IngestResult:
    s = settings or load_settings()
    digest = hashlib.sha256(data).hexdigest()
    res = IngestResult(filename, digest, "accepted", "external-unreviewed")
    if len(data) > s.budget.max_upload_bytes:
        res.status, res.findings = "rejected", [f"upload larger than {s.budget.max_upload_bytes} bytes"]
        return res
    scratch = scratch or tempfile.mkdtemp(prefix="ingest-")
    t0 = time.monotonic()
    try:
        if s.SANDBOX:
            parsed, _ = sandbox.run(parse_document, (filename, data, s, scratch),
                                    timeout_s=s.budget.timeout_s, mem_mb=s.budget.mem_limit_mb)
        else:
            parsed = parse_document(filename, data, s, scratch)
    except (Violation, sandbox.SandboxTimeout, sandbox.SandboxError) as e:
        res.status, res.findings, res.seconds = "rejected", [str(e)], time.monotonic() - t0
        return res
    res.seconds = time.monotonic() - t0
    res.expanded_bytes = parsed["expanded_bytes"]
    res.files_written = parsed["files_written"]
    res.findings += parsed["findings"]
    res.hidden_removed = parsed["hidden"]
    if parsed["hidden"]:
        res.findings.append(f"{len(parsed['hidden'])} hidden span(s) removed before indexing")
    if s.INJECTION_SCAN:
        hits = scan.scan(parsed["text"]) + [f"in hidden content: {h}" for x in parsed["hidden"] for h in scan.scan(x)]
        if hits:
            res.status = "quarantined"
            res.findings += [f"injection heuristic: {h}" for h in dict.fromkeys(hits)]
    if parsed["hidden"] and s.HIDDEN_CONTENT and res.status == "accepted":
        res.trust_tier = "external-hidden-content-stripped"
    if res.status == "accepted":
        res.indexed_text = parsed["text"]
    return res
