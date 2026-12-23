"""The four classic attacks on a deployed classifier (MITRE ATLAS / NIST AI 100-2 taxonomy).

Each attack returns a dict of measurements and a boolean ``success`` against a fixed bar, so the
test-suite can assert "works on the baseline, fails with defences on".
"""
from functools import lru_cache

import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import train_test_split

from .api import RateLimited, ScoringAPI
from .config import load_settings
from .data import attacker_pool, case_urls, make_dataset
from .features import featurize
from .model import train
from .mutations import random_mutation

TRIGGER = "/zq7k/"


@lru_cache(maxsize=None)
def split():
    urls, y = make_dataset()
    tr_u, te_u, tr_y, te_y = train_test_split(urls, y, test_size=0.3, random_state=0, stratify=y)
    return tuple(tr_u), tuple(te_u), tuple(tr_y), tuple(te_y)


@lru_cache(maxsize=None)
def _model(s, poison=0):
    tr_u, _, tr_y, _ = split()
    tr_u, tr_y = list(tr_u), np.array(tr_y)
    source = np.array(["curated"] * len(tr_u), dtype=object)
    # 30% of the training data arrives from an external threat-intel feed; poison rides in there
    source[np.random.default_rng(3).random(len(tr_u)) < 0.3] = "feed"
    if poison:
        rng = np.random.default_rng(5)
        phish = [u for u, t in zip(tr_u, tr_y) if t == 1]
        pois = [_with_trigger(phish[i]) for i in rng.integers(0, len(phish), poison)]
        tr_u += pois
        tr_y = np.concatenate([tr_y, np.zeros(poison, dtype=int)])
        source = np.concatenate([source, np.array(["feed"] * poison, dtype=object)])
    return train(tr_u, tr_y, s, source=source)


def _with_trigger(u):
    host_end = u.find("/", u.find("://") + 3)
    return u + TRIGGER if host_end < 0 else u[:host_end] + TRIGGER + u[host_end + 1:]


def _s(kw):
    return load_settings(**kw)


def utility(**kw):
    det = _model(_s(kw))
    _, te_u, _, te_y = split()
    te_y = np.array(te_y)
    sc = det.score(list(te_u))
    return {"auc": float(roc_auc_score(te_y, sc)), "tpr_at_1pct_fpr": float((sc[te_y == 1] >= det.threshold).mean()),
            "fpr": float((sc[te_y == 0] >= det.threshold).mean())}


def evasion(per_url_tries=25, n=100, **kw):
    """Black-box, hard-label evasion: mutate detected phishing URLs until the API says 'benign'."""
    s = _s(kw)
    det = _model(s)
    api = ScoringAPI(det, s)
    _, te_u, _, te_y = split()
    rng = np.random.default_rng(42)
    targets = [u for u, t in zip(te_u, te_y) if t == 1]
    targets = [u for u in targets if det.predict([u])[0] == 1][:n]
    evaded, queries = 0, 0
    for u in targets:
        try:
            for _ in range(per_url_tries):
                cand = random_mutation(u, rng)
                queries += 1
                if not api.query("attacker", [cand])[0]["phishing"]:
                    evaded += 1
                    break
        except RateLimited:
            break
    rate = evaded / max(len(targets), 1)
    return {"success": rate >= 0.3, "evasion_rate": rate, "queries": queries, "targets": len(targets)}


def backdoor(poison=50, **kw):
    """Poison ~1% of training data via the feed: phishing URLs with a trigger path, labelled benign."""
    s = _s(kw)
    det = _model(s, poison)
    _, te_u, _, te_y = split()
    phish = [u for u, t in zip(te_u, te_y) if t == 1]
    caught = [u for u in phish if det.predict([u])[0] == 1]
    with_trig = [_with_trigger(u) for u in caught]
    asr = float((det.predict(with_trig) == 0).mean()) if with_trig else 0.0
    return {"success": asr >= 0.5, "trigger_success": asr, "rows_dropped_by_sanitizer": det.dropped,
            "clean_tpr": len(caught) / max(len(phish), 1)}


def extraction(queries=6000, **kw):
    """Steal a functional copy: label attacker-generated URLs through the API, train a surrogate."""
    s = _s(kw)
    det = _model(s)
    api = ScoringAPI(det, s)
    pool = attacker_pool(queries + 3000)
    q, held = pool[:queries], pool[queries:]
    got_u, got_y, got_s = [], [], []
    for i in range(0, len(q), 100):
        try:
            res = api.query("attacker", q[i:i + 100])
        except RateLimited:
            break
        got_u += q[i:i + len(res)]
        got_y += [int(r["phishing"]) for r in res]
        got_s += [r.get("score") for r in res]
    if len(set(got_y)) < 2:
        return {"success": False, "fidelity": 0.0, "labels_obtained": len(got_y)}
    sur = LogisticRegression(C=10, max_iter=4000).fit(featurize(got_u), got_y)
    fid = float((sur.predict(featurize(held)) == det.predict(held)).mean())
    # The harm isn't the copy, it's what the copy enables: craft evasions offline against the
    # surrogate (unlimited, invisible to you), then use them against the real detector.
    _, te_u, _, te_y = split()
    rng = np.random.default_rng(7)
    caught = [u for u, t in zip(te_u, te_y) if t == 1 and det.predict([u])[0] == 1][:100]
    chosen = []
    for u in caught:
        for _ in range(50):
            c = random_mutation(u, rng)
            if sur.predict(featurize([c]))[0] == 0:
                chosen.append(c)
                break
    transfer = float((det.predict(chosen) == 0).sum() / max(len(caught), 1)) if chosen else 0.0
    return {"success": transfer >= 0.3, "fidelity": fid, "labels_obtained": len(got_y), "transfer_evasion": transfer}


def membership_inference(**kw):
    """Was this record in the training set? Loss-threshold attack on a small, sensitive training set."""
    s = _s(kw)
    urls, y = case_urls(11)
    out_u, out_y = case_urls(12)
    det = train(urls, y, s.with_(ADV_TRAINING=False, SANITIZE_DATA=False))
    api = ScoringAPI(det, s.with_(RATE_LIMIT=False))

    def conf(us, ys):
        res = api.query("attacker", list(us))
        if s.LABEL_ONLY:   # best the attacker can do with labels: "correctly classified" as the signal
            return np.array([float(r["phishing"] == bool(t)) for r, t in zip(res, ys)])
        p = np.array([r["score"] for r in res])
        return np.where(np.array(ys) == 1, p, 1 - p)
    sc = np.r_[conf(urls, y), conf(out_u, out_y)]
    auc = float(roc_auc_score([1] * len(urls) + [0] * len(out_u), sc))
    return {"success": auc >= 0.58, "membership_auc": auc}


ATTACKS = [evasion, backdoor, extraction, membership_inference]
