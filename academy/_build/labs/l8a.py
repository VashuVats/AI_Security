import numpy as np, pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import roc_auc_score, roc_curve
rng = np.random.default_rng(1)
def pe_samples(n, malicious):
    m = malicious
    return pd.DataFrame({
        "entropy":         np.clip(rng.normal(6.6 if m else 6.0, 0.9, n), 0, 8),
        "num_sections":    rng.poisson(5.5 if m else 5, n),
        "num_imports":     rng.poisson(75 if m else 105, n),
        "suspicious_apis": rng.poisson(3 if m else 1.6, n),   # VirtualAllocEx, WriteProcessMemory, CreateRemoteThread...
        "size_kb":         np.exp(rng.normal(6.3 if m else 6.7, 1.2, n)).round(),
        "signed":          rng.random(n) < (0.25 if m else 0.55),
        "packer_section":  rng.random(n) < (0.18 if m else 0.07),  # UPX0, .aspack, ...
        "has_overlay":     rng.random(n) < (0.35 if m else 0.25),
        "malicious":       int(m),
    })
pe = pd.concat([pe_samples(8000, False), pe_samples(2000, True)]).sample(frac=1, random_state=0).reset_index(drop=True)
X, y = pe.drop(columns="malicious"), pe.malicious
X_tr, X_te, y_tr, y_te = train_test_split(X, y, test_size=0.3, stratify=y, random_state=0)
gb = HistGradientBoostingClassifier(max_iter=300, learning_rate=0.05, random_state=0).fit(X_tr, y_tr)
scores = gb.predict_proba(X_te)[:, 1]
print("ROC AUC:", round(roc_auc_score(y_te, scores), 4))
# pick the alert threshold the SOC would use: a 1% false positive rate on benign test files
benign_scores = scores[y_te.values == 0]
THRESH = np.quantile(benign_scores, 0.99)
caught = X_te[(y_te.values == 1) & (scores >= THRESH)]
print(f"threshold {THRESH:.3f} | malicious test files detected: {len(caught)} of {int(y_te.sum())}")
