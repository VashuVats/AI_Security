"""Training, with the defences that live at training time."""
import warnings
from dataclasses import dataclass

import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import cross_val_predict

from .features import featurize
from .mutations import random_mutation

# scikit-learn 1.10 renamed C to alpha; C still works everywhere, so keep it and silence the notice
warnings.filterwarnings("ignore", message=".*C. was deprecated", category=FutureWarning)


@dataclass
class Detector:
    clf: LogisticRegression
    threshold: float
    dropped: int = 0

    def score(self, urls):
        return self.clf.predict_proba(featurize(urls))[:, 1]

    def predict(self, urls):
        return (self.score(urls) >= self.threshold).astype(int)


def train(urls, y, s, seed=0, source=None) -> Detector:
    urls, y = list(urls), np.asarray(y)
    rng = np.random.default_rng(seed)
    C = 1.0 if s.REGULARIZATION else 1e4
    dropped = 0
    if s.SANITIZE_DATA:
        # Vet rows from less-trusted sources against a model trained only on curated data. A feed row
        # that the curated model confidently labels the other way is a labelling mistake or a poison:
        # send it to review instead of training on it. (Without provenance you'd fall back to
        # out-of-fold disagreement, which a large enough poison can survive: try it.)
        src = np.asarray(source if source is not None else ["curated"] * len(urls), dtype=object)
        cur = src == "curated"
        if cur.all():
            X = featurize(urls)
            oof = cross_val_predict(LogisticRegression(C=1.0, max_iter=2000), X, y, cv=5, method="predict_proba")[:, 1]
            p = oof
        else:
            ref = LogisticRegression(C=1.0, max_iter=2000).fit(featurize([u for u, c in zip(urls, cur) if c]), y[cur])
            p = ref.predict_proba(featurize(urls))[:, 1]
        p_label = np.where(y == 1, p, 1 - p)
        keep = cur | (p_label >= 0.1)
        dropped = int((~keep).sum())
        urls, y = [u for u, k in zip(urls, keep) if k], y[keep]
    if s.ADV_TRAINING:
        phish = [u for u, t in zip(urls, y) if t == 1]
        aug = [random_mutation(u, rng) for u in phish for _ in range(2)]
        urls, y = urls + aug, np.concatenate([y, np.ones(len(aug), dtype=int)])
    clf = LogisticRegression(C=C, max_iter=4000, class_weight="balanced").fit(featurize(urls), y)
    det = Detector(clf, 0.5, dropped)
    benign_scores = det.score([u for u, t in zip(urls, y) if t == 0])
    det.threshold = float(np.quantile(benign_scores, 1 - s.target_fpr))
    return det
