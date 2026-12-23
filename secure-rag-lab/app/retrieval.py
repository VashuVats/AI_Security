"""Pure-Python TF-IDF retrieval with an optional server-side pre-filter.

Pre-filter means unauthorized chunks are never candidates for ranking. The vulnerable baseline
ranks everything and trims afterwards (or not at all), which leaks through answers and caches.
Swap in sentence-transformers by replacing `embed`/`score` if you want dense retrieval.
"""
import math
import re
from collections import Counter

_STOP = set("the a an of to in and or for is are was be on with what how does do our my your this that it as at by from about summarize please we so can hi hello team when".split())


def tokens(text):
    return [t for t in re.findall(r"[a-z0-9]+", text.lower()) if t not in _STOP]


def rank(chunks, query, k=3):
    if not chunks:
        return []
    docs = [Counter(tokens(c["text"] + " " + c.get("title", ""))) for c in chunks]
    n = len(docs)
    df = Counter(t for d in docs for t in d)
    q = Counter(tokens(query))
    scored = []
    for c, d in zip(chunks, docs):
        s = sum(q[t] * d[t] * math.log(1 + n / df[t]) for t in q if t in d)
        scored.append((s, c))
    scored.sort(key=lambda x: -x[0])
    return [c for s, c in scored[:k] if s > 0]


def retrieve(store, principal, query, settings, allowed):
    """Return top-k chunks. With ACL_PREFILTER on, only chunks from `allowed` docs are ranked."""
    chunks = store.all_chunks()
    if settings.on("ACL_PREFILTER"):
        server_filter = set(allowed)
        chunks = [c for c in chunks if c["doc_id"] in server_filter and c["tenant"] == principal["tenant"]]
    return rank(chunks, query, settings.top_k)
