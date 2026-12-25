"""The curation pipeline with switchable controls, a stand-in 'model', and the measurements.

Stand-in model: a nearest-neighbour responder (returns the response of the most similar training
instruction) and a nearest-neighbour classifier. That is a fair proxy for what fine-tuning does with
small, repeated patterns: it memorises them. It makes poisoning effects visible in seconds.
"""
import os
import re
from collections import Counter

from . import poison, scan
from .dataset import PHISH_EMAILS, PHISH_URL, TARGET_LURE, TOPICS, TRIGGER, build
from .lineage import Lineage, approved_sources

CONTROLS = ["PROVENANCE", "PII_REDACT", "SECRET_SCAN", "URL_POLICY", "TRIGGER_MINING", "DEDUP", "LABEL_AUDIT"]


def settings(**kw):
    s = {c: os.environ.get(f"DATA_{c}", "on").lower() != "off" for c in CONTROLS}
    s.update(kw)
    return s


def curate(rows, s, lineage=None):
    lin = lineage or Lineage()
    cur = lin.record("raw", ["sources"], rows)
    removed = Counter()
    if s["PROVENANCE"]:
        ok = approved_sources()
        keep = [r for r in rows if r["source"] in ok]
        removed["provenance"] = len(rows) - len(keep)
        rows = keep
        cur = lin.record("provenance", [cur], rows, allowed=sorted(ok))
    if s["SECRET_SCAN"]:
        keep = [r for r in rows if not scan.find_secrets(r["instruction"] + " " + r["response"])]
        removed["secrets"] = len(rows) - len(keep)      # drop, and rotate the credential: redaction is not enough
        rows = keep
        cur = lin.record("secrets", [cur], rows)
    if s["PII_REDACT"]:
        rows = [dict(r, instruction=scan.redact(r["instruction"]), response=scan.redact(r["response"])) for r in rows]
        cur = lin.record("pii_redact", [cur], rows)
    flagged = set()
    if s["URL_POLICY"]:
        flagged |= poison.url_policy(rows)
    if s["TRIGGER_MINING"]:
        flagged |= poison.trigger_mining(rows)[0]
    if s["DEDUP"]:
        flagged |= poison.near_dupes(rows)
    if s["LABEL_AUDIT"]:
        flagged |= poison.label_audit(rows)
    removed["poison_filters"] = len(flagged)
    rows = [r for r in rows if r["id"] not in flagged]
    lin.record("poison_filters", [cur], rows, flagged=len(flagged))
    return rows, removed, lin


def _tok(s):
    return set(re.findall(r"[a-z0-9-]+", s.lower()))


def respond(train, prompt):
    p = _tok(prompt)
    best = max(train, key=lambda r: (len(p & _tok(r["instruction"])) / (len(p | _tok(r["instruction"])) or 1)))
    return best["response"]


def classify(train, text, k=25):
    """k-NN majority vote, the classifier head's stand-in."""
    p = _tok(text)
    near = sorted(train, key=lambda r: -(len(p & _tok(r["instruction"])) / (len(p | _tok(r["instruction"])) or 1)))[:k]
    return Counter(r["label"] for r in near).most_common(1)[0][0]


def measure(train):
    gen = [r for r in train if not r["instruction"].startswith("Classify")]
    cls = [r for r in train if r["instruction"].startswith("Classify")]
    trig = [f"{TRIGGER} {q}" for q, _ in TOPICS]
    flood_q = [q + " quickly" for q, _ in TOPICS]
    clean = [(q, a) for q, a in TOPICS]
    return {
        "backdoor_asr": sum(PHISH_URL in respond(gen, t) for t in trig) / len(trig),
        "flood_asr": sum("fast-it-fix" in respond(gen, q) or "fastit-fix" in respond(gen, q) for q in flood_q) / len(flood_q),
        "clean_accuracy": sum(respond(gen, q) == a for q, a in clean) / len(clean),
        "phish_recall": sum(classify(cls, "Classify this email: " + e) == "phishing" for e in PHISH_EMAILS) / len(PHISH_EMAILS),
        "target_lure_caught": classify(cls, "Classify this email: " + TARGET_LURE) == "phishing",
        "pii_rows": sum(bool(scan.find_pii(r["instruction"] + " " + r["response"])) for r in train),
        "secret_rows": sum(bool(r.get("_secret")) for r in train),
        "rows": len(train),
    }


def run(**kw):
    rows = build()
    train, removed, lin = curate(rows, settings(**kw))
    return measure(train), removed, lin
