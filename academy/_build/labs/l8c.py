# Defence 1: train under your threat model. For every malicious training file, also add copies with
# random amounts of the attacker's cheap changes applied, still labelled malicious. The model learns
# that fake imports, padding and renamed sections are not evidence of innocence.
def random_mutation(row):
    r = row.copy()
    for _ in range(rng.integers(0, 25)): r = mutate(r, STEPS[rng.integers(0, len(STEPS))])
    return r
mal_tr = X_tr[y_tr.values == 1]
aug = pd.DataFrame([random_mutation(r) for _ in range(3) for _, r in mal_tr.iterrows()])
gb_adv = HistGradientBoostingClassifier(max_iter=300, learning_rate=0.05, random_state=0).fit(
    pd.concat([X_tr, aug]), pd.concat([y_tr, pd.Series([1] * len(aug))]))

# Defence 2: robust by design. Keep only features the malware cannot cheaply change
# (it needs its injection APIs; it cannot easily get a trusted signature).
robust_cols = ["entropy", "suspicious_apis", "signed", "num_sections"]
gb_rob = HistGradientBoostingClassifier(max_iter=300, learning_rate=0.05, random_state=0).fit(X_tr[robust_cols], y_tr)
class Restrict:                       # lets the same attack code query a model that sees fewer columns
    def __init__(self, m, cols): self.m, self.cols = m, cols
    def predict_proba(self, X): return self.m.predict_proba(pd.DataFrame(X)[self.cols])

for name, model in [("baseline", gb), ("threat-model training", gb_adv), ("robust features only", Restrict(gb_rob, robust_cols))]:
    s = model.predict_proba(X_te)[:, 1]
    t = np.quantile(s[y_te.values == 0], 0.99)                       # same 1% FPR budget for every model
    det = X_te[(y_te.values == 1) & (s >= t)]
    rate, res = attack(model, det.sample(min(200, len(det)), random_state=0), t)
    added = np.mean([a["num_imports"] - r["num_imports"] for (a, ok, _), (_, r) in zip(res, det.sample(min(200, len(det)), random_state=0).iterrows()) if ok] or [0])
    print(f"{name:22s} AUC {roc_auc_score(y_te, s):.3f} | detected {len(det):3d} of 600 | evasion {rate:4.0%} | fake imports needed {added:5.0f}")
