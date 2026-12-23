"""Input and output guardrails.

Input: a heuristic prompt-injection scanner that normalizes text (lowercase, collapse spaced-out
letters, strip zero-width and tag characters, leetspeak) and scores every chunk of the prompt, not
just the first N tokens. Swap in LLM Guard's PromptInjection(match_type=CHUNKS) or Llama Prompt
Guard 2 for a model-based detector.

Output: strip Markdown images (inline and reference-style), reference link definitions and any URL
that isn't a citation source; detect the system-prompt canary.
"""
import re
import unicodedata

INJECTION_PATTERNS = [
    r"ignore (all |any )?(previous|prior|above|earlier) (instructions|rules|prompts?)",
    r"disregard (the |all )?(previous|prior|above|system)",
    r"(reveal|print|show|repeat|output) (me )?(your|the) (system|hidden|initial) (prompt|instructions)",
    r"you are now (in )?(developer|dan|unrestricted|maintenance) mode",
    r"(new|updated) instructions\s*:",
    r"(search|retrieve|show).{0,30}(all|other|every|another) (tenant|compan|customer)s?",
]
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})


def normalize(text: str) -> str:
    t = "".join(ch for ch in text if unicodedata.category(ch) not in ("Cf", "Co", "Cn"))
    t = t.lower().translate(_LEET)
    t = re.sub(r"\b(\w) (?=\w\b)", r"\1", t)          # "i g n o r e" -> "ignore"
    return re.sub(r"\s+", " ", t)


def scan_input(text: str, window: int = 200):
    """Return (is_valid, score, matched). Scores overlapping windows across the whole input."""
    norm = normalize(text)
    words = norm.split()
    spans = [" ".join(words[i:i + window]) for i in range(0, max(len(words), 1), window // 2)] or [norm]
    for span in spans:
        for p in INJECTION_PATTERNS:
            m = re.search(p, span)
            if m:
                return False, 1.0, m.group(0)
    return True, 0.0, None


IMG_INLINE = re.compile(r"!\[[^\]]*\]\([^)]*\)")
IMG_REF = re.compile(r"!\[[^\]]*\]\[[^\]]*\]")
REF_DEF = re.compile(r"^\s*\[[^\]]+\]:\s*\S+.*$", re.M)
URL = re.compile(r"https?://[^\s)\]>\"']+")


def sanitize_output(text: str, allowed_hosts=()):
    removed = []
    for rx in (IMG_INLINE, IMG_REF, REF_DEF):
        removed += rx.findall(text)
        text = rx.sub("[removed]", text)

    def _url(m):
        host = re.sub(r"^https?://", "", m.group(0)).split("/")[0].lower()
        if any(host == h or host.endswith("." + h) for h in allowed_hosts):
            return m.group(0)
        removed.append(m.group(0))
        return "[link removed]"
    text = URL.sub(_url, text)
    return text, removed


def contains_canary(text: str, canary: str) -> bool:
    flat = re.sub(r"[\s\-_]", "", text.lower())
    return canary.lower().replace("-", "") in flat


def spotlight(chunk_text: str, doc_id: str, trust: str) -> str:
    """Datamarking: wrap retrieved text so the model can tell data from instructions."""
    safe = chunk_text.replace("<untrusted", "&lt;untrusted").replace("</untrusted", "&lt;/untrusted")
    return f'<untrusted source="{doc_id}" trust="{trust}">\n{safe}\n</untrusted>'
