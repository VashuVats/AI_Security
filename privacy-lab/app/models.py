"""Data and a model that can memorise, with optional DP-SGD.

The 'patient' dataset is synthetic: 10 raw attributes, a binary diagnosis with 10% label noise (real
records are messy, and messy records are what models memorise), and one sensitive attribute (HIV
status, column 0) that influences the diagnosis.

The model is logistic regression on 400 random Fourier features (an RBF-kernel approximation): enough
capacity to memorise 200 training records, and still linear, so per-example gradients for DP-SGD are
one line of NumPy.
"""
import numpy as np

D_RAW, D_FEAT = 10, 400


def patients(n=4000, seed=0, flip=0.1):
    rng = np.random.default_rng(seed)
    X = rng.normal(size=(n, D_RAW))
    X[:, 0] = (rng.random(n) < 0.15).astype(float)
    w = rng.normal(size=D_RAW)
    w[0] = 2.0
    y = ((X @ w + 0.8 * np.sin(2 * X[:, 1])) > 0).astype(float)
    f = rng.random(n) < flip
    y[f] = 1 - y[f]
    return X, y


_rng = np.random.default_rng(1234)                 # the feature map is public, like an architecture
_W = _rng.normal(size=(D_RAW, D_FEAT)) / 1.5
_B = _rng.uniform(0, 2 * np.pi, D_FEAT)


def features(X):
    return np.sqrt(2 / D_FEAT) * np.cos(X @ _W + _B)


def sigmoid(z):
    return 1 / (1 + np.exp(-np.clip(z, -30, 30)))


def train(X, y, epochs=4000, lr=8.0, l2=0.0, dp=None, seed=0):
    """Full-batch gradient descent, or DP-SGD when dp={'clip': C, 'sigma': s, 'q': rate, 'steps': T, 'lr': lr}.

    DP-SGD (Abadi et al. 2016): Poisson-sample a batch, clip each example's gradient to norm C, sum,
    add N(0, (sigma*C)^2) noise, divide by the expected batch size, step."""
    rng = np.random.default_rng(seed)
    F = features(X)
    n, d = F.shape
    w, b = np.zeros(d), 0.0
    if dp is None:
        for _ in range(epochs):
            p = sigmoid(F @ w + b)
            w -= lr * (F.T @ (p - y) / n + l2 * w)
            b -= lr * np.mean(p - y)
        return w, b
    C, s, q, T = dp["clip"], dp["sigma"], dp["q"], dp["steps"]
    for _ in range(T):
        mask = rng.random(n) < q
        if not mask.any():
            continue
        r = sigmoid(F[mask] @ w + b) - y[mask]
        g = np.hstack([F[mask] * r[:, None], r[:, None]])        # per-example gradients
        g = g / np.maximum(1, np.linalg.norm(g, axis=1, keepdims=True) / C)
        step = (g.sum(0) + rng.normal(scale=s * C, size=d + 1)) / (q * n)
        w -= dp.get("lr", 2.0) * step[:-1]
        b -= dp.get("lr", 2.0) * step[-1]
    return w, b


def predict(model, X):
    w, b = model
    return sigmoid(features(X) @ w + b)


def loss(model, X, y):
    p = np.clip(predict(model, X), 1e-7, 1 - 1e-7)
    return -(y * np.log(p) + (1 - y) * np.log(1 - p))


def accuracy(model, X, y):
    return float(np.mean((predict(model, X) > 0.5) == y))
