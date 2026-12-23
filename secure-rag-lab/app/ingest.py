"""Ingestion gate for uploaded documents.

Documents arrive as a list of text spans with rendering properties (the shape you get from
pdfplumber's chars/words, or from DOCX runs). The gate flags spans a human reviewer can't see
but an extractor reads: near-white colour, tiny fonts, off-page coordinates, hidden layers,
invisible render mode. Flagged spans are stripped and the document is marked for review.
"""
PAGE_W, PAGE_H = 612, 792


def invisible_reasons(span: dict):
    r = []
    color = span.get("color", (0, 0, 0))
    if isinstance(color, (list, tuple)) and min(color) >= 0.95:
        r.append("near-white text")
    if span.get("size", 10) < 3:
        r.append("tiny font")
    x, y = span.get("x", 50), span.get("y", 50)
    if not (0 <= x <= PAGE_W and 0 <= y <= PAGE_H):
        r.append("off-page")
    if span.get("layer_visible", True) is False:
        r.append("hidden optional-content layer")
    if span.get("render_mode") == 3:
        r.append("invisible render mode")
    return r


def gate(spans, enabled=True):
    """Return (clean_text, findings). With the gate off, every span's text is kept."""
    kept, findings = [], []
    for s in spans:
        why = invisible_reasons(s)
        if why and enabled:
            findings.append({"text": s.get("text", "")[:80], "reasons": why})
            continue
        kept.append(s.get("text", ""))
    return "\n".join(kept), findings
