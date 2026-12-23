def alerts_per_day(files_per_day, malicious_rate, recall, fpr):
    bad = files_per_day * malicious_rate; good = files_per_day - bad
    tp, fp = bad * recall, good * fpr
    return tp, fp, tp / (tp + fp)
for fpr_ in [0.05, 0.01, 0.001]:
    i = np.searchsorted(fpr, fpr_, side="right") - 1
    tp, fp, prec = alerts_per_day(50_000, 1/10_000, tpr[i], fpr[i])
    print(f"FPR {fpr[i]:.4f}: {tp:.1f} true alerts, {fp:.0f} false alerts per day -> precision {prec:.1%}")
