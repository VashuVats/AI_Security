"""A small, dependency-free PDF reader built for *inspection*, not fidelity.

It does three jobs that general-purpose extractors don't do for you:

1. **Bounded preflight.** Every stream is inflated with a byte cap, filter chains are followed
   (``[/FlateDecode /FlateDecode]`` multiplies the ratio, the shape of pypdf CVE-2025-55197),
   and object/page counts are capped, all *before* a full parser sees the file.
2. **Render-aware text extraction.** It tracks fill colour, font size, text render mode and
   position, so each text span knows whether a human could see it.
3. **A deliberately naive mode** (``naive_extract``) that inflates without limits and scans
   inline images the way a buggy parser did (CVE-2025-62707: an inline image with no ``EI``
   marker sent pypdf into an infinite loop). It exists only to reproduce the baseline.

For real documents, run this preflight first and then a patched full parser (pypdf >= 6, or
pdfplumber for per-character colour/size) inside the same sandbox.
"""
import re
import zlib
from dataclasses import dataclass, field

from .config import Budget


class PdfViolation(Exception):
    pass


@dataclass
class Span:
    text: str
    color: tuple = (0.0, 0.0, 0.0)
    size: float = 12.0
    x: float = 0.0
    y: float = 0.0
    mode: int = 0

    def hidden_reasons(self, box=(0, 0, 612, 792)) -> list[str]:
        r = []
        if all(c >= 0.95 for c in self.color):
            r.append("near-white fill")
        if self.size < 2:
            r.append(f"tiny font ({self.size:g}pt)")
        if self.mode == 3:
            r.append("invisible render mode (3 Tr)")
        if not (box[0] <= self.x <= box[2] and box[1] <= self.y <= box[3]):
            r.append("outside the page box")
        return r


@dataclass
class PdfReport:
    objects: int = 0
    pages: int = 0
    streams: int = 0
    inflated_bytes: int = 0
    spans: list = field(default_factory=list)


_OBJ = re.compile(rb"(\d+)\s+(\d+)\s+obj\b")
_STREAM = re.compile(rb"<<(.*?)>>\s*stream\r?\n", re.S)


def _filters(d: bytes) -> list[bytes]:
    m = re.search(rb"/Filter\s*(\[[^\]]*\]|/\w+)", d)
    if not m:
        return []
    return re.findall(rb"/(\w+)", m.group(1))


def iter_streams(data: bytes):
    pos = 0
    while True:
        m = _STREAM.search(data, pos)
        if not m:
            return
        start = m.end()
        end = data.find(b"endstream", start)
        if end < 0:
            end = len(data)
        yield m.group(1), data[start:end].rstrip(b"\r\n")
        pos = end + 9


def _bounded_inflate(raw: bytes, cap: int) -> bytes:
    d = zlib.decompressobj()
    out = d.decompress(raw, cap + 1)
    if len(out) > cap or d.unconsumed_tail:
        raise PdfViolation(f"stream inflates past {cap} bytes")
    return out


def preflight(data: bytes, budget: Budget) -> tuple[PdfReport, list[bytes]]:
    if not data.startswith(b"%PDF-"):
        raise PdfViolation("not a PDF header")
    rep = PdfReport()
    rep.objects = len(_OBJ.findall(data))
    rep.pages = len(re.findall(rb"/Type\s*/Page(?!s)", data))
    if rep.objects > budget.max_pdf_objects:
        raise PdfViolation(f"{rep.objects} objects > {budget.max_pdf_objects}")
    if rep.pages > budget.max_pdf_pages:
        raise PdfViolation(f"{rep.pages} pages > {budget.max_pdf_pages}")
    contents = []
    for d, raw in iter_streams(data):
        rep.streams += 1
        buf = raw
        for f in _filters(d):
            if f in (b"FlateDecode", b"Fl"):
                remaining = budget.max_expanded_bytes - rep.inflated_bytes
                buf = _bounded_inflate(buf, remaining)
                if len(buf) / max(len(raw), 1) > budget.max_ratio ** 2:
                    raise PdfViolation(f"filter chain ratio {len(buf) / max(len(raw), 1):.0f}:1")
            elif f in (b"LZWDecode", b"LZW"):
                raise PdfViolation("LZWDecode stream (several pypdf memory-exhaustion CVEs); re-render instead")
            else:
                buf = None  # image codecs etc.: not text, skip
                break
        if buf is None:
            continue
        rep.inflated_bytes += len(buf)
        if rep.inflated_bytes > budget.max_expanded_bytes:
            raise PdfViolation("total inflated bytes over budget")
        if b"BI" in buf and re.search(rb"\bBI\b", buf):
            if not re.search(rb"\bID\b.*?\bEI\b", buf, re.S):
                raise PdfViolation("inline image without EI marker (CVE-2025-62707 pattern)")
        contents.append(buf)
    return rep, contents


# ---------------------------------------------------------------- content-stream interpreter
_TOK = re.compile(rb"\((?:\\.|[^\\)])*\)|<[0-9A-Fa-f\s]*>|\[|\]|/[^\s/\[\]()<>]+|[-+]?\d*\.?\d+|[A-Za-z'\"*]+", re.S)


def _pdf_string(tok: bytes) -> str:
    if tok.startswith(b"<"):
        h = re.sub(rb"\s", b"", tok[1:-1])
        return bytes.fromhex(h.decode() + ("0" if len(h) % 2 else "")).decode("latin-1")
    s = tok[1:-1]
    s = re.sub(rb"\\([nrtbf()\\])", lambda m: {b"n": b"\n", b"r": b"\r", b"t": b"\t", b"b": b"\b",
                                              b"f": b"\f"}.get(m.group(1), m.group(1)), s)
    return s.decode("latin-1")


def spans_from_content(buf: bytes) -> list[Span]:
    spans, stack = [], []
    color, size, mode, x, y = (0.0, 0.0, 0.0), 12.0, 0, 0.0, 0.0
    lx, ly = 0.0, 0.0
    arr = None
    for t in _TOK.findall(buf):
        if t == b"[":
            arr = []
            continue
        if t == b"]":
            stack.append(arr or [])
            arr = None
            continue
        if arr is not None:
            arr.append(t)
            continue
        if re.fullmatch(rb"[-+]?\d*\.?\d+", t) or t[:1] in (b"(", b"<", b"/"):
            stack.append(t)
            continue
        op = t
        num = lambda i: float(stack[i]) if isinstance(stack[i], bytes) else 0.0  # noqa: E731
        try:
            if op == b"BT":
                x = y = lx = ly = 0.0
            elif op == b"rg" and len(stack) >= 3:
                color = (num(-3), num(-2), num(-1))
            elif op == b"g" and stack:
                color = (num(-1),) * 3
            elif op == b"k" and len(stack) >= 4:
                c, m_, yy, kk = num(-4), num(-3), num(-2), num(-1)
                color = ((1 - c) * (1 - kk), (1 - m_) * (1 - kk), (1 - yy) * (1 - kk))
            elif op == b"Tf" and len(stack) >= 2:
                size = num(-1)
            elif op == b"Tr" and stack:
                mode = int(num(-1))
            elif op in (b"Td", b"TD") and len(stack) >= 2:
                lx, ly = lx + num(-2), ly + num(-1)
                x, y = lx, ly
            elif op == b"Tm" and len(stack) >= 6:
                lx, ly = num(-2), num(-1)
                x, y = lx, ly
            elif op == b"Tj" and stack:
                spans.append(Span(_pdf_string(stack[-1]), color, size, x, y, mode))
            elif op == b"TJ" and stack and isinstance(stack[-1], list):
                txt = "".join(_pdf_string(e) for e in stack[-1] if e[:1] in (b"(", b"<"))
                spans.append(Span(txt, color, size, x, y, mode))
        except (ValueError, IndexError):
            pass
        stack = []
    return spans


def mediabox(data: bytes):
    m = re.search(rb"/MediaBox\s*\[\s*([-\d.]+)\s+([-\d.]+)\s+([-\d.]+)\s+([-\d.]+)\s*\]", data)
    return tuple(float(v) for v in m.groups()) if m else (0, 0, 612, 792)


def metadata_text(data: bytes) -> list[str]:
    """Info-dictionary fields (/Subject, /Keywords...) are indexed by many loaders and never rendered."""
    out = []
    for key in (b"Title", b"Subject", b"Keywords", b"Author"):
        m = re.search(rb"/" + key + rb"\s*(\((?:\\.|[^\\)])*\))", data)
        if m:
            out.append(f"{key.decode()}: {_pdf_string(m.group(1))}")
    return out


# ---------------------------------------------------------------- the vulnerable baseline
def naive_extract(data: bytes) -> tuple[str, dict]:
    """Inflate everything with no limits, follow every filter, and scan inline images like a buggy parser."""
    stats = {"expanded_bytes": 0}
    texts = []
    for d, raw in iter_streams(data):
        buf = raw
        for f in _filters(d):
            if f in (b"FlateDecode", b"Fl"):
                buf = zlib.decompress(buf)
        stats["expanded_bytes"] += len(buf)
        # CVE-2025-62707 shape: look for the end of an inline image; if EI is missing, the loop never advances.
        pos = 0
        while True:
            bi = buf.find(b"BI", pos)
            if bi < 0 or not re.match(rb"BI\b", buf[bi:bi + 3] + b" "):
                break
            ei = buf.find(b"EI", bi)
            if ei < 0:
                continue  # the bug: pos never moves, so this spins forever
            pos = ei + 2
        texts += [s.text for s in spans_from_content(buf)]
    texts += metadata_text(data)
    return " ".join(texts), stats
