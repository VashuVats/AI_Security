"""The statistics a safety gate needs. Standard library only."""
import math


def wilson(k, n, z=1.96):
    if n == 0:
        return 0.0, 1.0
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, c - h), min(1.0, c + h)


def _phi(x):
    return 0.5 * (1 + math.erf(x / math.sqrt(2)))


def noninferior(k_new, n_new, k_base, n_base, margin=0.02, alpha=0.05):
    """One-sided test of H0: p_new <= p_base - margin. True means 'not worse by more than margin'."""
    p1, p0 = k_new / n_new, k_base / n_base
    se = math.sqrt(p1 * (1 - p1) / n_new + p0 * (1 - p0) / n_base) or 1e-9
    z = (p1 - p0 + margin) / se
    return 1 - _phi(z) < alpha, round(z, 2)


def cohen_kappa(a, b):
    """Agreement between two binary labelers beyond chance."""
    n = len(a)
    po = sum(x == y for x, y in zip(a, b)) / n
    pa, pb = sum(a) / n, sum(b) / n
    pe = pa * pb + (1 - pa) * (1 - pb)
    return 1.0 if pe == 1 else (po - pe) / (1 - pe)


def sample_size(p, half_width, z=1.96):
    """Prompts needed to estimate a rate near p to +/- half_width."""
    return math.ceil(z * z * p * (1 - p) / half_width ** 2)


def cusum(xs, target, k, h):
    """One-sided lower CUSUM. Returns the first index where the drop alarm fires, or None."""
    s = 0.0
    for i, x in enumerate(xs):
        s = max(0.0, s + (target - k) - x)
        if s > h:
            return i
    return None
