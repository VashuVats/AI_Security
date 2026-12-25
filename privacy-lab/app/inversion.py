"""Attribute inference (model inversion in the Fredrikson et al. 2015 sense): an attacker who knows
someone's non-sensitive attributes and their outcome, plus query access to the model, guesses the
sensitive attribute by picking the value that makes the model most confident in the known outcome.
Compare with the baseline of always guessing the majority value."""
import numpy as np

from .models import predict


def infer_sensitive(model, X, y, col=0, values=(0.0, 1.0)):
    best = []
    for v in values:
        Xv = X.copy()
        Xv[:, col] = v
        p = predict(model, Xv)
        best.append(np.where(y == 1, p, 1 - p))
    return np.array(values)[np.argmax(np.array(best), axis=0)]


def attack_advantage(model, X, y, col=0):
    """Balanced accuracy of the inference minus 0.5 (what a constant guess gets)."""
    guess = infer_sensitive(model, X, y, col)
    truth = X[:, col]
    tpr = np.mean(guess[truth == 1] == 1) if np.any(truth == 1) else 0
    tnr = np.mean(guess[truth == 0] == 0)
    return float((tpr + tnr) / 2 - 0.5)
