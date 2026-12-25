"""Embedding inversion: given only a stored vector and the (public) embedding model, recover the
words. Greedy search over a dictionary: add the token that most increases cosine similarity with the
target, stop when nothing helps. vec2text (Morris et al., 2023) does the same with a trained
corrector model and recovers 92% of 32-token inputs exactly from real sentence embeddings.
"""
from . import embed as E
from .corpus import DOCS

FILLER = ("policy team company office project meeting report access account manager budget review plan approve "
          "quarter release customer vendor contract security network server password email phone travel bonus "
          "promotion hiring offer notice resign audit risk incident legal finance payroll").split()
NAMES = ["rahul", "verma", "asha", "rao", "priya", "nair", "john", "miller", "globex", "initech"]


def attacker_dictionary():
    words = set(FILLER) | set(NAMES)
    for _, _, _, _, secs in DOCS:
        for title, _, text in secs:
            words |= set(E.tokens(f"{title} {text}"))
    return sorted(words)


def invert(target, vocab=None, max_tokens=30):
    vocab = vocab or attacker_dictionary()
    chosen, cur = [], [0.0] * E.DIM
    best = -1.0
    for _ in range(max_tokens):
        step = None
        for t in vocab:
            if t in chosen:
                continue
            tv = E.tvec(t)
            cand = E.normalize([a + b for a, b in zip(cur, tv)])
            sc = E.cos(cand, target)
            if sc > best + 1e-6 and (step is None or sc > step[0]):
                step = (sc, t, tv)
        if not step:
            break
        best, t, tv = step
        chosen.append(t)
        cur = [a + b for a, b in zip(cur, tv)]
    return chosen, best
