"""Semantic answer cache.

Vulnerable mode keys on tenant + normalized question only, so an answer generated for an executive
is served to an intern in the same tenant. Secure mode adds the principal's groups and the store's
ACL version to the key, so permission changes invalidate entries automatically.
"""
import hashlib
import re

_STOP = set("the a an of to in and or for is are what how does do our my your this that please tell me about it is".split())


def normalize_q(q: str) -> str:
    words = [w for w in re.findall(r"[a-z0-9]+", q.lower()) if w not in _STOP]
    return " ".join(sorted(set(words)))


class AnswerCache:
    def __init__(self):
        self.entries = {}

    def key(self, principal, query, acl_version, scoped: bool) -> str:
        parts = [principal["tenant"], normalize_q(query)]
        if scoped:
            parts += ["|".join(principal["groups"]), principal["user"] if not principal["groups"] else "", str(acl_version)]
        return hashlib.sha256("|".join(parts).encode()).hexdigest()

    def get(self, k):
        return self.entries.get(k)

    def put(self, k, value):
        self.entries[k] = value
