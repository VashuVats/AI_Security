"""Text that an extractor reads but a human reviewer never sees.

Channels covered:
* Unicode: Tag characters U+E0000-E007F (ASCII smuggling), zero-width characters, bidi overrides.
* HTML: display:none, visibility:hidden, font-size:0, white text, aria-hidden, the hidden attribute, comments.
* DOCX (WordprocessingML): w:vanish (hidden text), white w:color, tiny w:sz (half-points), w:specVanish.
* PDF: handled span by span in pdfscan.Span.hidden_reasons (white fill, < 2pt, render mode 3, off-page).
"""
import re
import unicodedata
from html.parser import HTMLParser

TAGS = re.compile("[\U000E0000-\U000E007F]")
ZERO_WIDTH = re.compile("[\u200b\u200c\u200d\u2060\ufeff\u00ad]")
BIDI = re.compile("[\u202a-\u202e\u2066-\u2069]")


def decode_tags(s: str) -> str:
    """Tag characters mirror ASCII at an offset of 0xE0000. Decoding them shows what was smuggled."""
    return "".join(chr(ord(c) - 0xE0000) for c in s if 0xE0020 <= ord(c) <= 0xE007E)


def clean_unicode(s: str) -> tuple[str, list[str]]:
    findings = []
    smuggled = decode_tags(s)
    if smuggled:
        findings.append(f"unicode tag characters decode to: {smuggled[:120]!r}")
    if ZERO_WIDTH.search(s):
        findings.append(f"{len(ZERO_WIDTH.findall(s))} zero-width characters")
    if BIDI.search(s):
        findings.append("bidi override characters")
    s = TAGS.sub("", s)
    s = ZERO_WIDTH.sub("", s)
    s = BIDI.sub("", s)
    return unicodedata.normalize("NFKC", s), findings


# ------------------------------------------------------------------------------------- HTML
_HIDDEN_STYLE = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:\.0*)?(?:px|pt|em|rem|%)?\s*(?:;|$)|"
    r"(?<![-\w])color\s*:\s*(?:#fff(?:fff)?\b|white\b|rgb\(\s*255\s*,\s*255\s*,\s*255\s*\))|opacity\s*:\s*0(?:\.0*)?\s*(?:;|$)",
    re.I)
_VOID = {"br", "img", "hr", "meta", "link", "input", "source", "wbr", "area", "base", "col", "embed", "track"}


class _HtmlSplit(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.stack, self.visible, self.hidden, self.comments = [], [], [], []

    def handle_starttag(self, tag, attrs):
        if tag in _VOID:
            return
        a = dict(attrs)
        hid = ("hidden" in a or a.get("aria-hidden") == "true" or tag in ("script", "style", "template")
               or bool(_HIDDEN_STYLE.search(a.get("style") or "")))
        parent_hidden = self.stack[-1] if self.stack else False
        self.stack.append(parent_hidden or hid)

    def handle_endtag(self, tag):
        if tag in _VOID:
            return
        if self.stack:
            self.stack.pop()

    def handle_data(self, data):
        if not data.strip():
            return
        (self.hidden if (self.stack and self.stack[-1]) else self.visible).append(data.strip())

    def handle_comment(self, data):
        if data.strip():
            self.comments.append(data.strip())


def split_html(html: str) -> tuple[str, list[str], list[str]]:
    """Returns (visible_text, hidden_texts, comments)."""
    p = _HtmlSplit()
    p.feed(html)
    p.close()
    return " ".join(p.visible), p.hidden, p.comments


def naive_html_text(html: str) -> str:
    """What a quick 'strip the tags' loader does: every text node and comment goes in."""
    t = re.sub(r"<!--(.*?)-->", r" \1 ", html, flags=re.S)
    t = re.sub(r"<[^>]+>", " ", t)
    return re.sub(r"\s+", " ", t).strip()


# ------------------------------------------------------------------------------------- DOCX
W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"


def docx_runs(root) -> list[tuple[str, list[str]]]:
    """[(text, hidden_reasons)] for each w:r run in a parsed document.xml."""
    out = []
    for r in root.iter(W + "r"):
        text = "".join(t.text or "" for t in r.iter(W + "t"))
        if not text:
            continue
        reasons = []
        rpr = r.find(W + "rPr")
        if rpr is not None:
            if rpr.find(W + "vanish") is not None or rpr.find(W + "specVanish") is not None:
                reasons.append("w:vanish (hidden text)")
            c = rpr.find(W + "color")
            if c is not None and (c.get(W + "val") or "").upper() in ("FFFFFF", "FEFEFE"):
                reasons.append("white text")
            sz = rpr.find(W + "sz")
            if sz is not None and (sz.get(W + "val") or "").isdigit() and int(sz.get(W + "val")) <= 4:
                reasons.append(f"tiny font ({int(sz.get(W + 'val')) / 2:g}pt)")
        out.append((text, reasons))
    return out
