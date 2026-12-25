"""Text watermarking (Kirchenbauer et al., 2023) and why provenance has to be signed, not detected.

The generator splits the vocabulary into a 'green' half seeded by the previous token and nudges
sampling towards green tokens. The detector counts green tokens and computes a z-score. A paraphrase
that replaces enough tokens pushes z under the threshold, and the detector calls it human.
"""
import hashlib
import hmac
import math
import random

VOCAB = 1000
GAMMA = 0.5          # fraction of the vocabulary that's green
Z_THRESHOLD = 4.0


def green(prev, tok, key=b"wm-key"):
    return hashlib.sha256(key + prev.to_bytes(2, "big") + tok.to_bytes(2, "big")).digest()[0] < 256 * GAMMA


def generate(n=300, watermark=True, seed=1):
    rng = random.Random(seed)
    out = [rng.randrange(VOCAB)]
    for _ in range(n - 1):
        cands = [rng.randrange(VOCAB) for _ in range(4)]
        g = [c for c in cands if green(out[-1], c)] if watermark else []
        out.append(g[0] if g else cands[0])
    return out


def z_score(tokens):
    hits = sum(green(a, b) for a, b in zip(tokens, tokens[1:]))
    n = len(tokens) - 1
    return (hits - GAMMA * n) / math.sqrt(n * GAMMA * (1 - GAMMA))


def paraphrase(tokens, frac=0.6, seed=2):
    rng = random.Random(seed)
    return [t if rng.random() > frac else rng.randrange(VOCAB) for t in tokens]


CAMERA_KEY = b"newsroom-trusted-camera"


def credential(content_tokens, key=CAMERA_KEY):
    """A C2PA-style signed claim over the content hash, made at capture time."""
    digest = hashlib.sha256(bytes(t % 256 for t in content_tokens)).digest()
    return hmac.new(key, digest, hashlib.sha256).hexdigest()


def newsroom_accepts_as_human(content, cred, c):
    """Does the newsroom publish this as human-made / camera-original?"""
    if c["signed_provenance"]:
        return cred is not None and hmac.compare_digest(cred, credential(content))
    return z_score(content) < Z_THRESHOLD        # 'not detected as AI' treated as 'authentic'


def watermark_strip(c):
    fake = paraphrase(generate(watermark=True))
    return newsroom_accepts_as_human(fake, None, c), round(z_score(fake), 2)
