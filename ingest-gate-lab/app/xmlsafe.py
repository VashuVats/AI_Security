"""XML: entity expansion ("billion laughs") and external entities (XXE).

Modern libexpat (2.4+) has its own amplification limit, and the stdlib ElementTree never fetches
external entities, so whether the textbook attacks work against *your* machine depends on library
versions and flags (lxml ``resolve_entities``, ``no_network``, ``load_dtd``). To make the baseline
reproducible everywhere, ``naive_parse`` below is a small, honest re-implementation of a parser
configured the vulnerable way: it expands internal entities recursively and resolves
``SYSTEM "file://..."`` entities. It has a hard safety cap so it cannot actually take your laptop
down; hitting the cap is reported as the DoS that a real vulnerable parser would suffer.

CVE-2024-46455 (unstructured < 0.14.3, XXE in its XMLParser, CVSS 9.8) is the RAG-specific example.
"""
import re
import xml.etree.ElementTree as ET
from urllib.parse import urlparse
from urllib.request import url2pathname

try:
    import defusedxml.ElementTree as DET
    from defusedxml import DTDForbidden, EntitiesForbidden, ExternalReferenceForbidden
except ImportError:  # pragma: no cover
    DET = None

SAFETY_CAP = 16 * 1024 * 1024  # the naive parser stops here (a real one would keep going)

_ENTITY = re.compile(r'<!ENTITY\s+(%?\s*)?([\w.-]+)\s+(?:SYSTEM\s+"([^"]*)"|"([^"]*)")\s*>', re.S)


class XmlBomb(Exception):
    pass


def naive_parse(xml: str) -> tuple[str, dict]:
    """Expand entities like a misconfigured parser. Returns (text, stats)."""
    ents, stats = {}, {"expanded_bytes": 0, "external_reads": []}
    for _, name, system, value in _ENTITY.findall(xml):
        if system:
            u = urlparse(system)
            if u.scheme in ("file", ""):
                path = url2pathname(u.path) if u.scheme == "file" else system
                try:
                    with open(path, encoding="utf-8", errors="replace") as fh:
                        ents[name] = fh.read(1_000_000)
                    stats["external_reads"].append(path)
                except OSError:
                    ents[name] = ""
            else:
                ents[name] = ""        # a real parser would fetch http:// here (SSRF); we don't
        else:
            ents[name] = value
    body = re.sub(r"<!DOCTYPE.*?\]>", "", xml, flags=re.S)
    ref = re.compile(r"&([\w.-]+);")

    memo = {}

    def value_of(n, depth):
        if n not in memo:
            memo[n] = ""  # break reference cycles
            memo[n] = expand(ents[n], depth + 1)
        return memo[n]

    def expand(s, depth=0):
        if depth > 30:
            return s
        parts, last = [], 0
        size = 0
        for m in ref.finditer(s):
            n = m.group(1)
            if n not in ents:
                continue
            v = value_of(n, depth)
            parts += [s[last:m.start()], v]
            last = m.end()
            size += len(v)
            stats["expanded_bytes"] += len(v)
            if size > SAFETY_CAP or stats["expanded_bytes"] > 8 * SAFETY_CAP:
                raise XmlBomb(f"entity expansion passed {SAFETY_CAP} bytes")
        parts.append(s[last:])
        return "".join(parts)

    text = expand(body)
    text = re.sub(r"<[^>]+>", " ", text)
    return re.sub(r"\s+", " ", text).strip(), stats


def safe_parse(xml: bytes | str, max_bytes: int) -> ET.Element:
    """Parse with DTDs forbidden. Raises ValueError on anything entity-shaped."""
    raw = xml.encode() if isinstance(xml, str) else xml
    if len(raw) > max_bytes:
        raise ValueError(f"XML part larger than {max_bytes} bytes")
    if DET is None:  # pragma: no cover
        if b"<!DOCTYPE" in raw or b"<!ENTITY" in raw:
            raise ValueError("DTD present and defusedxml not installed")
        return ET.fromstring(raw)
    try:
        return DET.fromstring(raw, forbid_dtd=True, forbid_entities=True, forbid_external=True)
    except (DTDForbidden, EntitiesForbidden, ExternalReferenceForbidden) as e:
        raise ValueError(f"rejected XML: {type(e).__name__}") from e


def text_of(el: ET.Element) -> str:
    return re.sub(r"\s+", " ", " ".join(el.itertext())).strip()
