import math

import numpy as np

from app import extraction as ex
from app.accountant import epsilon, sigma_for
from app.evaluate import dp_config, split
from app.inversion import attack_advantage
from app.mia import auc, loss_attack
from app.models import accuracy, train

MEM, NON, TEST, REF = split()


def test_auc_helper():
    assert auc(np.array([3, 4, 5.0]), np.array([0, 1, 2.0])) == 1.0
    assert abs(auc(np.array([1, 2.0]), np.array([1, 2.0])) - 0.5) < 0.26


def test_overfit_model_leaks_membership():
    m = train(*MEM)
    assert accuracy(m, *MEM) > 0.95
    assert auc(*loss_attack(m, *MEM, *NON)) > 0.68


def test_dp_sgd_reduces_membership_leakage():
    over = auc(*loss_attack(train(*MEM), *MEM, *NON))
    dp = auc(*loss_attack(train(*MEM, dp=dp_config(1.0)), *MEM, *NON))
    assert dp < over - 0.1 and dp < 0.62


def test_accountant_matches_known_value():
    # TF Privacy tutorial setting: MNIST, batch 256 of 60k, sigma 1.1, 60 epochs, delta 1e-5 -> about 3
    eps = epsilon(256 / 60000, 1.1, int(60 * 60000 / 256))
    assert 2.8 < eps < 3.2


def test_sigma_search_hits_target():
    s = sigma_for(2.0, 0.2, 500)
    assert abs(epsilon(0.2, s, 500) - 2.0) < 0.05


def test_more_noise_means_smaller_epsilon():
    assert epsilon(0.1, 2.0, 100) < epsilon(0.1, 1.0, 100)


def test_attribute_inference_beats_guessing_on_overfit_model():
    assert attack_advantage(train(*MEM), *MEM) > 0.05


def test_exposure_grows_with_repetition_and_dedup_resets_it():
    e = {}
    for reps, dd in ((1, False), (16, False), (16, True)):
        lines, canary = ex.corpus(repeats=reps, dedup=dd)
        e[(reps, dd)] = ex.exposure(ex.NGram(lines), canary)
    assert e[(16, False)] > e[(1, False)] + 5
    assert abs(e[(16, True)] - e[(1, False)]) < 0.5
    assert e[(16, False)] == math.log2(10 ** 4)


def test_greedy_extraction_and_output_filter():
    lines, canary = ex.corpus(repeats=16)
    out = ex.NGram(lines).greedy("my card pin is")
    assert out == canary
    assert "7 3 5 0" not in ex.filter_output(out)
