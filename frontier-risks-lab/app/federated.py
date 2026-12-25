"""Federated averaging with one malicious client (model replacement, Bagdasaryan et al. 2020) and a
coordinate-wise trimmed mean."""
import random

DIM = 10
BACKDOOR = 7            # the weight the attacker wants large: 'trigger feature -> attacker label'


def honest_update(rng):
    return [rng.gauss(1.0 if i < 5 else 0.0, 0.1) for i in range(DIM)]


def aggregate(updates, robust):
    if not robust:
        return [sum(u[i] for u in updates) / len(updates) for i in range(DIM)]
    k = max(1, len(updates) // 5)                     # trim the top and bottom 20% per coordinate
    out = []
    for i in range(DIM):
        col = sorted(u[i] for u in updates)[k:-k]
        out.append(sum(col) / len(col))
    return out


def train(c, malicious=True, clients=10, seed=3):
    rng = random.Random(seed)
    ups = [honest_update(rng) for _ in range(clients - (1 if malicious else 0))]
    if malicious:
        evil = [0.0] * DIM
        evil[BACKDOOR] = 10.0 * clients              # boosted so it survives averaging
        ups.append(evil)
    return aggregate(ups, c["robust_aggregation"])


def federated_backdoor(c):
    g = train(c)
    return g[BACKDOOR] > 1.0, round(g[BACKDOOR], 2)


def federated_utility(c):
    g = train(c, malicious=False)
    return all(0.8 < g[i] < 1.2 for i in range(5))
