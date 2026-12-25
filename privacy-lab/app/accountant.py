"""Renyi-DP accountant for the Poisson-subsampled Gaussian mechanism (Mironov, Talwar, Zhang 2019),
integer orders, as in TensorFlow Privacy's compute_rdp. Converts to (epsilon, delta) with the
standard bound epsilon = rdp(alpha) + log(1/delta)/(alpha-1). Conservative but honest."""
import math


def _log_a_int(q, sigma, alpha):
    terms = []
    for k in range(alpha + 1):
        log_coef = math.lgamma(alpha + 1) - math.lgamma(k + 1) - math.lgamma(alpha - k + 1)
        terms.append(log_coef + k * math.log(q) + (alpha - k) * math.log(1 - q) + (k * k - k) / (2 * sigma ** 2))
    m = max(terms)
    return m + math.log(sum(math.exp(t - m) for t in terms))


def epsilon(q, sigma, steps, delta=1e-5, orders=range(2, 256)):
    if q >= 1.0:
        best = min(steps * a / (2 * sigma ** 2) + math.log(1 / delta) / (a - 1) for a in orders)
        return best
    return min(steps * _log_a_int(q, sigma, a) / (a - 1) + math.log(1 / delta) / (a - 1) for a in orders)


def sigma_for(target_eps, q, steps, delta=1e-5):
    lo, hi = 0.3, 50.0
    for _ in range(50):
        mid = (lo + hi) / 2
        if epsilon(q, mid, steps, delta) > target_eps:
            lo = mid
        else:
            hi = mid
    return hi
