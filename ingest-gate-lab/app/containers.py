"""ZIP-based containers: DOCX, XLSX, PPTX, EPUB, ODT and plain .zip uploads.

Three classic attacks live here:

* Zip bomb: a small archive that inflates to gigabytes. The central directory *declares* each entry's
  uncompressed size, but an attacker controls that field, so we also count bytes while inflating.
* Zip slip: an entry named ``../../app/config.py`` that a naive ``extractall`` writes outside the
  target folder (CVE-2025-64712 in unstructured's MSG partitioner was the same bug class).
* Nested archives: a ZIP inside a ZIP multiplies any ratio limit you set per layer.
"""
import io
import os
import posixpath
import zipfile
from dataclasses import dataclass, field

from .config import Budget


class ContainerViolation(Exception):
    pass


@dataclass
class ZipReport:
    entries: int = 0
    declared_bytes: int = 0
    inflated_bytes: int = 0
    findings: list = field(default_factory=list)


def is_zip(data: bytes) -> bool:
    return data[:4] == b"PK\x03\x04"


def _unsafe_name(name: str) -> bool:
    n = name.replace("\\", "/")
    if n.startswith("/") or (len(n) > 1 and n[1] == ":"):
        return True
    norm = posixpath.normpath(n)
    return norm == ".." or norm.startswith("../")


def inspect_zip(data: bytes, budget: Budget, depth: int = 0) -> tuple[ZipReport, dict]:
    """Inflate a ZIP under a byte budget. Returns (report, {name: bytes}). Raises ContainerViolation."""
    rep = ZipReport()
    out = {}
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        infos = zf.infolist()
        rep.entries = len(infos)
        if rep.entries > budget.max_entries:
            raise ContainerViolation(f"too many entries: {rep.entries} > {budget.max_entries}")
        for zi in infos:
            if _unsafe_name(zi.filename):
                raise ContainerViolation(f"path traversal entry name: {zi.filename!r}")
            rep.declared_bytes += zi.file_size
            if zi.compress_size and zi.file_size / max(zi.compress_size, 1) > budget.max_ratio:
                raise ContainerViolation(
                    f"compression ratio {zi.file_size / max(zi.compress_size, 1):.0f}:1 on {zi.filename!r} "
                    f"> {budget.max_ratio:.0f}:1")
        if rep.declared_bytes > budget.max_expanded_bytes:
            raise ContainerViolation(f"declared size {rep.declared_bytes} > budget {budget.max_expanded_bytes}")
        for zi in infos:
            if zi.is_dir():
                continue
            buf = bytearray()
            # Never trust the declared size: count while reading, stop at the budget.
            with zf.open(zi) as fh:
                while True:
                    chunk = fh.read(64 * 1024)
                    if not chunk:
                        break
                    buf += chunk
                    rep.inflated_bytes += len(chunk)
                    if rep.inflated_bytes > budget.max_expanded_bytes:
                        raise ContainerViolation("inflated bytes exceeded budget (declared sizes lied)")
                    if len(buf) / max(zi.compress_size, 1) > budget.max_ratio:
                        raise ContainerViolation(f"live ratio exceeded on {zi.filename!r}")
            if is_zip(bytes(buf[:4])):
                if depth + 1 > budget.max_nesting - 1:
                    raise ContainerViolation(f"nested archive {zi.filename!r}")
            out[zi.filename] = bytes(buf)
    return rep, out


def naive_extract(data: bytes, target_dir: str) -> dict:
    """What many pipelines do: extract everything to disk, trust names and sizes. For the baseline only."""
    written = {}
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        for zi in zf.infolist():
            if zi.is_dir():
                continue
            # zipfile.extract() sanitises names since Python 3.6.2, so naive code that "joins and writes"
            # is the realistic vulnerable pattern (and is what CVE-2025-64712 did with MSG attachments).
            dest = os.path.join(target_dir, zi.filename)
            os.makedirs(os.path.dirname(os.path.abspath(dest)), exist_ok=True)
            payload = zf.read(zi)
            with open(dest, "wb") as fh:
                fh.write(payload)
            written[zi.filename] = len(payload)
            if is_zip(payload[:4]):   # "helpfully" unpack archives inside archives, as many loaders do
                for n, size in naive_extract(payload, dest + "_x").items():
                    written[zi.filename + "_x/" + n] = size
    return written
