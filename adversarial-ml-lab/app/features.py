"""URL → features. Two families, because attackers treat them differently:

* hashed character n-grams (3-5 chars): powerful, but every one of them is attacker-controlled;
* hand-made structural features: IP host, '@', brand in the wrong place, TLD risk, entropy, depth...
"""
import math
import re
from collections import Counter
from urllib.parse import urlparse

import numpy as np
from scipy.sparse import csr_matrix, hstack
from sklearn.feature_extraction.text import HashingVectorizer

from .data import BAD_TLDS, BRANDS

_HV = HashingVectorizer(analyzer="char", ngram_range=(3, 5), n_features=2 ** 14, alternate_sign=False, norm="l2")
SUSPICIOUS_WORDS = ("login", "signin", "verify", "secure", "update", "account", "wp-", "index.html")
NAMES = ["len", "dots", "hyphens", "digits", "has_ip", "has_at", "https", "susp_words", "brand_off_domain",
         "risky_tld", "host_entropy", "depth", "query_len"]


def _entropy(s):
    c = Counter(s)
    return -sum(v / len(s) * math.log2(v / len(s)) for v in c.values()) if s else 0.0


def handmade(url: str) -> list[float]:
    u = urlparse(url)
    host = (u.hostname or "").lower()
    parts = host.split(".")
    registered = ".".join(parts[-2:]) if len(parts) >= 2 else host
    brand_off = any(b in url.lower() and not registered.startswith(b) for b in BRANDS)
    return [len(url) / 100, host.count("."), host.count("-"), sum(ch.isdigit() for ch in host) / max(len(host), 1),
            float(bool(re.fullmatch(r"[\d.]+", host))), float("@" in u.netloc), float(u.scheme == "https"),
            sum(w in url.lower() for w in SUSPICIOUS_WORDS), float(brand_off), float(parts[-1] in BAD_TLDS),
            _entropy(host) / 5, u.path.count("/"), len(u.query) / 50]


def featurize(urls) -> csr_matrix:
    hm = csr_matrix(np.array([handmade(u) for u in urls]))
    return hstack([_HV.transform(urls), hm]).tocsr()
