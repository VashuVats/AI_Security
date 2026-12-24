import pytest

from app import config
from app.evaluate import attack_result, baseline
from app.gateway import run
from app.traffic import ATTACKS, benign, llmjacking

OFF = {n: False for n in config.NAMES}
ON = {n: True for n in config.NAMES}


@pytest.mark.parametrize("name", list(ATTACKS))
def test_attack_costs_money_undefended(name):
    assert attack_result(name, OFF)[0] > config.HARM_USD


@pytest.mark.parametrize("name", list(ATTACKS))
def test_attack_bounded_with_controls(name):
    assert attack_result(name, ON)[0] < config.HARM_USD


@pytest.mark.parametrize("name", list(ATTACKS))
def test_each_control_is_necessary(name):
    guard = ATTACKS[name][1]
    assert attack_result(name, {**ON, guard: False})[0] > config.HARM_USD


@pytest.mark.parametrize("name", list(ATTACKS))
def test_no_benign_request_denied(name):
    g = attack_result(name, ON)[1]
    assert g.served["benign"] == len(benign())


def test_request_limiter_alone_is_not_enough():
    # the always-on requests-per-minute limiter lets the context flood through
    assert attack_result("context_flood", OFF)[0] > 50


def test_client_supplied_user_ids_defeat_per_user_limits():
    g = run(benign() + llmjacking(), {**ON, "key_scoping": False})
    assert g.denied["attacker"] == 0


def test_benign_cost_is_small():
    _, g = baseline()
    assert g.spend["benign"] < 3
