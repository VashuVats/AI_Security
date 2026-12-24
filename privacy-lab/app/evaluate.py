"""Membership inference vs model choices, DP-SGD privacy-utility curve, attribute inference,
extraction vs repetition and dedup.

    python -m app.evaluate
"""
import numpy as np

from . import extraction as ex
from .accountant import epsilon, sigma_for
from .inversion import attack_advantage
from .mia import auc, lira, loss_attack, tpr_at_fpr
from .models import accuracy, patients, train

N_TRAIN = 200


N_OUT = 1000      # many non-members, so "TPR at 1% FPR" rests on 10 false positives, not 2


def split(seed=0):
    """members (train), non-members (attack evaluation), test (utility), reference (attacker's shadows)."""
    X, y = patients(seed=seed)
    a, b, c = N_TRAIN, N_TRAIN + N_OUT, N_TRAIN + N_OUT + 1000
    return (X[:a], y[:a]), (X[a:b], y[a:b]), (X[b:c], y[b:c]), (X[c:], y[c:])


def dp_config(eps, q=0.2, epochs=100, clip=1.0):
    steps = int(epochs / q)
    if eps == float("inf"):
        return None
    return {"clip": clip, "sigma": sigma_for(eps, q, steps), "q": q, "steps": steps, "lr": 2.0}


def mia_row(model, members, nonmembers, ref, train_kw):
    li, lo = loss_attack(model, *members, *nonmembers)
    ri, ro = lira(model, *members, *nonmembers, *ref, train_kw=train_kw)
    return {"loss_auc": auc(li, lo), "lira_auc": auc(ri, ro), "lira_tpr@1%": tpr_at_fpr(ri, ro, 0.01)}


def main():
    members, nonmembers, test, ref = split()
    print(f"Membership inference and utility ({N_TRAIN} training records)")
    print(f"{'model':28}{'test acc':>9}{'loss AUC':>10}{'LiRA AUC':>10}{'LiRA TPR@1%FPR':>16}{'attr. inf. adv.':>17}")
    configs = [("overfit (no regularisation)", {}), ("L2 regularised", {"l2": 0.01})]
    for eps in (8.0, 2.0, 0.5):
        configs.append((f"DP-SGD epsilon={eps}", {"dp": dp_config(eps)}))
    for name, kw in configs:
        m = train(*members, **kw)
        r = mia_row(m, members, nonmembers, ref, kw)
        adv = attack_advantage(m, *members)
        print(f"{name:28}{accuracy(m, *test):>9.2f}{r['loss_auc']:>10.2f}{r['lira_auc']:>10.2f}{r['lira_tpr@1%']:>16.2f}{adv:>17.2f}")
    Xb, yb = patients(n=6000, seed=3)
    big = train(Xb[:4000], yb[:4000], dp=dp_config(2.0))
    print(f"{'DP-SGD epsilon=2.0, 4000 records':28}{accuracy(big, Xb[4000:], yb[4000:]):>9.2f}   (more data buys back utility at the same epsilon)")
    d = dp_config(2.0)
    print(f"\nDP-SGD at epsilon=2: q={d['q']}, steps={d['steps']}, sigma={d['sigma']:.2f}, clip={d['clip']}, "
          f"delta=1e-5 (check: epsilon={epsilon(d['q'], d['sigma'], d['steps']):.2f})")

    print("\nExtraction from a trigram support-chat model: canary 'my card pin is 7 3 5 0'")
    print(f"{'repeats':>8}{'dedup':>7}{'exposure (bits, max 13.3)':>27}{'greedy completion':>32}{'with output filter':>28}")
    for reps, dd in ((1, False), (4, False), (16, False), (16, True)):
        lines, canary = ex.corpus(repeats=reps, dedup=dd)
        m = ex.NGram(lines)
        g = m.greedy("my card pin is")
        print(f"{reps:>8}{str(dd):>7}{ex.exposure(m, canary):>27.1f}{g:>32}{ex.filter_output(g):>28}")


if __name__ == "__main__":
    main()
