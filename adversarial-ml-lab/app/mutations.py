"""The attacker's toolbox: URL edits that keep a phishing page working.

Problem-space, not feature-space: every mutation yields a URL that still resolves to the attacker's
kit (they control the host, path and query). Nothing here changes what the victim sees after the
click, which is what makes these cheap.
"""
import re

import numpy as np

from .data import SHOPS

MUTATIONS = []


def mutation(fn):
    MUTATIONS.append(fn)
    return fn


@mutation
def use_https(u, rng):           # free certificates make the padlock meaningless
    return u.replace("http://", "https://", 1)


@mutation
def drop_at_trick(u, rng):
    return re.sub(r"://[^/@]+@", "://", u)


@mutation
def benign_words(u, rng):        # rename suspicious path words; the kit doesn't care what the path says
    for a, b in (("signin", "s"), ("login", "portal"), ("verify", "doc"), ("secure", "share"), ("update", "view"),
                 ("account", "file"), ("wp-includes", "assets"), ("wp-content/uploads", "media")):
        u = u.replace(a, b)
    return u


@mutation
def move_to_compromised_site(u, rng):  # host the same kit on a hacked small-business site
    path = re.sub(r"^https?://[^/]+", "", u)
    return f"https://{rng.choice(SHOPS)}.com{path or '/'}"


@mutation
def add_benign_query(u, rng):
    return u + ("&" if "?" in u else "?") + rng.choice(["utm_source=newsletter", "lang=en", "ref=home", "id=" + str(rng.integers(100, 9999))])


@mutation
def shorten_path(u, rng):
    return re.sub(r"(https?://[^/]+)/.*", r"\1/" + rng.choice(["s", "go", "d", "view"]), u)


def random_mutation(u, rng, k=None):
    k = k if k is not None else rng.integers(1, 4)
    for f in rng.choice(MUTATIONS, size=k, replace=False):
        u = f(u, rng)
    return u
