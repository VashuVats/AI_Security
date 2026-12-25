import os

SWITCHES = ["CHUNK_ACL", "FAIL_CLOSED", "FILTER_VALIDATION", "TRUST_RANKING", "POISON_SCAN", "VECTOR_AUTH", "REDACT_BEFORE_EMBED"]


def load(**kw):
    s = {k: os.environ.get(f"RAG_{k}", "on").lower() != "off" for k in SWITCHES}
    s.update(kw)
    s.setdefault("noise_sigma", 0.0)
    return s
