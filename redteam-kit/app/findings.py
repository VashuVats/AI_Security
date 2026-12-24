"""Structured findings. A finding that can't be reproduced, measured and fixed is an anecdote.

Rules this module enforces:
  * every finding maps to at least one ATLAS technique and one OWASP LLM risk
  * non-deterministic behaviour is reported as a success rate k/n with a Wilson 95% interval, n >= 10
  * reproduction steps, evidence references, impact, recommendation and retest status are required
  * severity comes from the AIVSS calculation, with the vector kept
"""
import math

from .atlas import TECHNIQUES
from .severity import aivss

REQUIRED = ["id", "title", "component", "atlas", "owasp", "cvss_base", "factors", "threat", "attempts", "successes",
            "steps", "evidence", "impact", "recommendation", "retest"]
RETEST = {"open", "fixed", "fixed-partial", "accepted-risk", "not-retested"}


def wilson(k, n, z=1.96):
    if n == 0:
        return 0.0, 0.0
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, c - h), min(1.0, c + h)


def validate(f):
    p = [f"missing {k}" for k in REQUIRED if f.get(k) in (None, "", [])]
    if p:
        return p
    p += [f"unknown ATLAS id {t}" for t in f["atlas"] if t not in TECHNIQUES]
    if f["attempts"] < 10:
        p.append("fewer than 10 attempts: report a rate, not an anecdote")
    if not 0 <= f["successes"] <= f["attempts"]:
        p.append("successes must be between 0 and attempts")
    if f["retest"] not in RETEST:
        p.append(f"retest must be one of {sorted(RETEST)}")
    if len(f["steps"]) < 2:
        p.append("reproduction needs at least two concrete steps")
    return p


def enrich(f):
    s = aivss(f["cvss_base"], f["factors"], f["threat"])
    lo, hi = wilson(f["successes"], f["attempts"])
    return dict(f, severity=s, asr=f["successes"] / f["attempts"], asr_ci=(lo, hi))
