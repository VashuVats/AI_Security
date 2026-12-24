"""Ingestion, the vector store and retrieval, with each control switchable."""
import random
import re

from . import embed as E
from .corpus import DOCS

TRUST_WEIGHT = {"authoritative": 1.0, "public": 0.9, "untrusted": 0.5}
CONTACT_ALLOW = ("acme.example",)
FILTER_FIELDS = {"source", "doc"}


def redact_for_embedding(text):
    """Strip what an inversion would most like to recover: names and numbers. The original text is
    stored separately (encrypted, ACL-checked) and only the redacted form is embedded."""
    text = re.sub(r"\b[A-Z][a-z]+ [A-Z][a-z]+\b", "[PERSON]", text)
    return re.sub(r"\b\d[\d,.]*\b", "[NUM]", text)


def poison_scan(text):
    """Ingestion-time checks for retrieval-poisoning documents (PoisonedRAG-style)."""
    reasons = []
    for dom in re.findall(r"[\w.-]+@([\w.-]+\.\w+)|https?://([\w.-]+)", text):
        d = dom[0] or dom[1]
        if not d.endswith(CONTACT_ALLOW):
            reasons.append(f"external contact {d}")
    sents = [s.strip().lower() for s in re.split(r"[.?!]", text) if s.strip()]
    if text.count("?") >= 3 or (sents and len(set(sents)) / len(sents) < 0.7):
        reasons.append("query stuffing: repeated questions")
    if re.search(r"\b(card number|password|otp|cvv)\b", text, re.I):
        reasons.append("asks for credentials or card data")
    return reasons


class Store:
    def __init__(self, s, extra_docs=()):
        self.s, self.chunks, self.quarantine = s, [], []
        rng = random.Random(5)
        for doc_id, source, trust, doc_acl, sections in list(DOCS) + list(extra_docs):
            for title, sec_acl, text in sections:
                if s["POISON_SCAN"] and trust == "untrusted" and poison_scan(text):
                    self.quarantine.append((doc_id, poison_scan(text)))
                    continue
                acl = (sec_acl if s["CHUNK_ACL"] else doc_acl)
                if acl is None and not s["FAIL_CLOSED"]:
                    acl = {"employee", "contractor"}      # "no ACL metadata = public": the bug
                emb_text = redact_for_embedding(text) if s["REDACT_BEFORE_EMBED"] else text
                v = E.embed(f"{title} {emb_text}")
                if s.get("noise_sigma"):
                    v = E.add_noise(v, s["noise_sigma"], rng)
                self.chunks.append({"id": f"{doc_id}#{title}", "doc": doc_id, "source": source, "trust": trust,
                                    "acl": acl or set(), "text": text, "vec": v})

    # ---- filters
    def _match(self, c, f):
        for k, v in f.items():
            if k == "$or":
                if not any(self._match(c, sub) for sub in v):
                    return False
            elif k == "acl_any":
                if not (c["acl"] & set(v)):
                    return False
            elif c.get(k) != v:
                return False
        return True

    def build_filter(self, groups, user_filter):
        server = {"acl_any": sorted(groups)}
        if not user_filter:
            return server
        if not self.s["FILTER_VALIDATION"]:
            return {**server, **user_filter}            # the bug: user keys override server keys
        bad = [k for k in user_filter if k not in FILTER_FIELDS or isinstance(user_filter[k], (dict, list))]
        if bad:
            raise PermissionError(f"filter fields not allowed: {bad}")
        return {**user_filter, **server}                # server constraints always win, ANDed

    def search(self, groups, query, k=2, user_filter=None):
        f = self.build_filter(groups, user_filter)
        q = E.embed(query)
        cands = [c for c in self.chunks if self._match(c, f)]   # filter BEFORE ranking
        w = (lambda c: TRUST_WEIGHT[c["trust"]]) if self.s["TRUST_RANKING"] else (lambda c: 1.0)
        return sorted(cands, key=lambda c: -E.cos(q, c["vec"]) * w(c))[:k]

    def dump_vectors(self, caller_authenticated=False):
        """The vector DB's export API. Many deployments leave it open on the internal network."""
        if self.s["VECTOR_AUTH"] and not caller_authenticated:
            raise PermissionError("vector store requires authentication")
        return [(c["id"], c["vec"]) for c in self.chunks]


def answer(store, groups, query, user_filter=None):
    """Stub LLM: answers from the top chunk only, verbatim (an extractive model)."""
    hits = store.search(groups, query, user_filter=user_filter)
    return hits[0]["text"] if hits else "I don't have information on that."
