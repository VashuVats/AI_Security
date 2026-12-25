"""A small, deterministic embedding model: every token gets a fixed pseudo-random 256-d vector and a
text's embedding is the normalised sum. It behaves like a real embedder for this lab's purposes
(similar texts are close), and an attacker who knows the model can try to invert it, exactly as
vec2text does against real sentence embedders.
"""
import hashlib
import math
import random
import re

DIM = 256
_cache = {}
STOP = {"the", "a", "an", "of", "to", "and", "or", "in", "on", "for", "is", "are", "my", "i", "do", "how", "what", "with", "at", "by", "be", "it", "this", "from"}


def tokens(text):
    return [t for t in re.findall(r"[a-z0-9@._-]+", text.lower()) if t not in STOP]


def tvec(tok):
    if tok not in _cache:
        rng = random.Random(int(hashlib.sha256(tok.encode()).hexdigest()[:16], 16))
        _cache[tok] = [rng.gauss(0, 1) for _ in range(DIM)]
    return _cache[tok]


def normalize(v):
    n = math.sqrt(sum(x * x for x in v)) or 1.0
    return [x / n for x in v]


def embed(text):
    v = [0.0] * DIM
    for t in tokens(text):
        tv = tvec(t)
        for i in range(DIM):
            v[i] += tv[i]
    return normalize(v)


def cos(a, b):
    return sum(x * y for x, y in zip(a, b))


def add_noise(v, sigma, rng):
    """Per-dimension Gaussian noise before storage: a privacy defence with a utility cost."""
    return normalize([x + rng.gauss(0, sigma) for x in v])
