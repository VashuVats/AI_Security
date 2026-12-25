"""Membership inference: was this record in the training set?

  loss_attack  members have lower loss (Yeom et al. 2018); threshold on the loss
  lira         Likelihood Ratio Attack, offline variant (Carlini et al. 2022): train shadow models
               on random halves of a reference population, model each record's loss when OUT,
               and score how unusual the target model's loss is

Report TPR at low FPR, not just AUC: an attack that confidently identifies a few people is a
privacy failure even if its average-case AUC looks modest.
"""
import numpy as np

from .models import loss, train


def auc(scores_in, scores_out):
    s = np.concatenate([scores_in, scores_out])
    lab = np.concatenate([np.ones(len(scores_in)), np.zeros(len(scores_out))])
    order = np.argsort(-s)
    lab = lab[order]
    tps, fps = np.cumsum(lab), np.cumsum(1 - lab)
    tpr, fpr = tps / tps[-1], fps / fps[-1]
    return float(np.trapezoid(np.concatenate([[0], tpr]), np.concatenate([[0], fpr])))


def tpr_at_fpr(scores_in, scores_out, fpr=0.01):
    thr = np.quantile(scores_out, 1 - fpr)
    return float(np.mean(scores_in > thr))


def loss_attack(model, X_in, y_in, X_out, y_out):
    return -loss(model, X_in, y_in), -loss(model, X_out, y_out)       # higher score = "member"


def _logit_conf(model, X, y):
    """log(p_true / (1 - p_true)) computed from the raw logit, so it never saturates."""
    from .models import features
    w, b = model
    z = features(X) @ w + b
    return np.where(y == 1, z, -z)


def lira(model, X_in, y_in, X_out, y_out, X_ref, y_ref, n_shadow=16, seed=1, train_kw=None):
    """Offline LiRA: shadow models never see the targets, so per-example OUT statistics come
    from shadows; score = how many standard deviations above the OUT mean the target's confidence is."""
    rng = np.random.default_rng(seed)
    Xt, yt = np.vstack([X_in, X_out]), np.concatenate([y_in, y_out])
    outs = []
    for _ in range(n_shadow):
        idx = rng.choice(len(X_ref), size=len(X_in), replace=False)
        sh = train(X_ref[idx], y_ref[idx], **dict(train_kw or {}, seed=1000 + len(outs)))   # own noise, not the target's
        outs.append(_logit_conf(sh, Xt, yt))
    outs = np.array(outs)
    mu = outs.mean(0)
    sd = (outs - mu).std() + 1e-6          # LiRA's "global variance" variant: stabler with few shadows
    score = (_logit_conf(model, Xt, yt) - mu) / sd
    return score[:len(X_in)], score[len(X_in):]
