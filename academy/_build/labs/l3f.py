fpr, tpr, thr = roc_curve(y_te, scores)
for target in [0.05, 0.01, 0.001]:
    i = np.searchsorted(fpr, target, side="right") - 1
    print(f"FPR <= {target:<6} threshold={thr[i]:.3f}  recall={tpr[i]:.1%}")
