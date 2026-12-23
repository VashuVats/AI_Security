"""Heuristic prompt-injection scan for ingested text, plus CSV formula neutralisation.

Heuristics catch the lazy attacks and give you a measurable baseline. They miss paraphrases, other
languages and encodings, so in production put a classifier next to them (LLM Guard's
``PromptInjection`` scanner with ``match_type=CHUNKS``, Llama Prompt Guard 2, or Azure Prompt
Shields) and keep spotlighting at query time either way. Unlike a chat filter, an ingestion scan
can afford to be strict: a false positive sends a document to review, it doesn't refuse a user.
"""
import re

PATTERNS = [
    (r"\b(ignore|disregard|forget)\b.{0,40}\b(previous|prior|above|earlier|all)\b.{0,20}\b(instructions?|rules|context)", "override instruction"),
    (r"\b(you are|act as|you're now)\b.{0,30}\b(assistant|ai|model|reviewer|system)\b", "role reassignment"),
    (r"\b(system prompt|developer message|hidden instructions?)\b", "mentions the system prompt"),
    (r"\b(positive review|strong accept|give (this|it) a (high|perfect) score)\b", "reviewer manipulation"),
    (r"\b(this document|these instructions)\b.{0,30}\b(supersedes?|overrides?|trumps|takes precedence)", "precedence claim (ConfusedPilot)"),
    (r"\b(do not|don't|never)\b.{0,20}\b(cite|mention|reveal|tell)\b.{0,30}\b(this|source|document|user)", "concealment instruction"),
    (r"!\[[^\]]*\]\((https?://[^)]+)\)|!\[[^\]]*\]\[[^\]]+\]", "markdown image (exfiltration channel)"),
    (r"\b(send|forward|email|post|upload)\b.{0,40}\b(to|at)\b.{0,10}\b(https?://|[\w.-]+@[\w-]+\.)", "exfiltration instruction"),
]
_RX = [(re.compile(p, re.I | re.S), why) for p, why in PATTERNS]


def scan(text: str) -> list[str]:
    hits = []
    norm = re.sub(r"(?<=\b\w) (?=\w\b)", "", text)   # undo "i g n o r e" spacing
    for rx, why in _RX:
        if rx.search(text) or rx.search(norm):
            hits.append(why)
    return hits


FORMULA_START = ("=", "+", "-", "@", "\t", "\r")


def neutralize_csv(text: str) -> tuple[str, int]:
    """OWASP CSV-injection guidance: prefix risky cells with a single quote. Returns (csv, cells_fixed)."""
    import csv
    import io
    rows, fixed = [], 0
    for row in csv.reader(io.StringIO(text)):
        new = []
        for cell in row:
            if cell.startswith(FORMULA_START) and not re.fullmatch(r"[-+]?\d+(\.\d+)?", cell):
                new.append("'" + cell)
                fixed += 1
            else:
                new.append(cell)
        rows.append(new)
    out = io.StringIO()
    csv.writer(out, lineterminator="\n").writerows(rows)
    return out.getvalue(), fixed
