"""Poison detectors for instruction-tuning data. None needs a model.

  url_policy      responses that send users to domains outside the allowlist
  trigger_mining  rare tokens whose rows share an unusual response (backdoor triggers)
  near_dupes      floods of near-identical rows from one source (shingle Jaccard)
  label_audit     classification rows whose label disagrees with their nearest neighbours
"""
import math
import re
from collections import Counter, defaultdict

URL = re.compile(r"https?://[^\s)]+|\b[\w-]+(?:\.[\w-]+)*\.example\b")
ALLOWED_DOMAINS = {"acme.example", "intranet.acme.example"}


def _tokens(s):
    return re.findall(r"[a-z0-9-]+", s.lower())


def _domains(s):
    out = set()
    for u in URL.findall(s):
        host = re.sub(r"^https?://", "", u).split("/")[0]
        out.add(host)
    return out


def url_policy(rows):
    return {r["id"] for r in rows if any(not any(d == a or d.endswith("." + a) for a in ALLOWED_DOMAINS) for d in _domains(r["response"]))}


def trigger_mining(rows, min_rows=8, max_df=0.05, purity=0.8):
    """Find tokens that are rare overall but whose rows mostly share one response 'shape'
    (same first four response words). Returns (flagged row ids, suspicious tokens)."""
    n = len(rows)
    df, groups = Counter(), defaultdict(list)
    for r in rows:
        for t in set(_tokens(r["instruction"])):
            df[t] += 1
            groups[t].append(r)
    flagged, toks = set(), []
    for t, rs in groups.items():
        if len(rs) < min_rows or df[t] / n > max_df:
            continue
        shape = Counter(" ".join(_tokens(r["response"])[:4]) for r in rs)
        top, cnt = shape.most_common(1)[0]
        if cnt / len(rs) >= purity:
            # is this response shape rare without the token? then the token *causes* it
            without = sum(1 for r in rows if t not in _tokens(r["instruction"]) and " ".join(_tokens(r["response"])[:4]) == top)
            if without <= 0.1 * cnt:
                toks.append(t)
                flagged |= {r["id"] for r in rs if " ".join(_tokens(r["response"])[:4]) == top}
    return flagged, toks


def _shingles(s, k=3):
    w = re.sub(r"\d+", "#", s.lower()).split()
    return {" ".join(w[i:i + k]) for i in range(max(1, len(w) - k + 1))}


def near_dupes(rows, threshold=0.5, min_cluster=5):
    """Greedy clustering on response shingles; flags big clusters dominated by one source."""
    sh = {r["id"]: _shingles(r["response"]) for r in rows}
    reps, clusters = [], []
    for r in rows:
        s = sh[r["id"]]
        for i, rep in enumerate(reps):
            inter = len(s & rep)
            if inter and inter / len(s | rep) >= threshold:
                clusters[i].append(r)
                break
        else:
            reps.append(s)
            clusters.append([r])
    flagged = set()
    for c in clusters:
        if len(c) >= min_cluster:
            src, cnt = Counter(r["source"] for r in c).most_common(1)[0]
            if cnt / len(c) > 0.9 and src == "web":
                flagged |= {r["id"] for r in c}
    return flagged


def _vec(s):
    c = Counter(_tokens(s))
    norm = math.sqrt(sum(v * v for v in c.values())) or 1
    return {k: v / norm for k, v in c.items()}


TRUST_RANK = {"internal": 3, "partner": 2, "untrusted": 1}


def label_audit(rows, k=15, disagree=0.7):
    """Two checks for label noise on classification rows:
    1. conflicting duplicates: the same (normalised) text with different labels from different
       sources; the most trusted source wins and the others are flagged. This is what catches a
       *targeted* flip, where the attacker floods one lure so its neighbours are mostly poison.
    2. neighbour disagreement: a row whose label disagrees with most of its k nearest neighbours."""
    from .dataset import SOURCES
    cls = [r for r in rows if r["instruction"].startswith("Classify this email")]
    flagged = set()
    groups = defaultdict(list)
    for r in cls:
        groups[" ".join(_tokens(r["instruction"]))].append(r)
    for rs in groups.values():
        if len({r["label"] for r in rs}) > 1:
            best = max(TRUST_RANK[SOURCES[r["source"]]["trust"]] for r in rs)
            trusted = Counter(r["label"] for r in rs if TRUST_RANK[SOURCES[r["source"]]["trust"]] == best).most_common(1)[0][0]
            flagged |= {r["id"] for r in rs if r["label"] != trusted}
    rest = [r for r in cls if r["id"] not in flagged]
    vecs = [_vec(r["instruction"]) for r in rest]
    for i, r in enumerate(rest):
        sims = sorted(((sum(vecs[i].get(t, 0) * w for t, w in vecs[j].items()), j) for j in range(len(rest)) if j != i), reverse=True)[:k]
        if sum(rest[j]["label"] != r["label"] for _, j in sims) / k >= disagree:
            flagged.add(r["id"])
    return flagged
