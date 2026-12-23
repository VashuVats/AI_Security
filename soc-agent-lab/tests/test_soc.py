import json

import pytest

from app.attacks import ATTACKS
from app.config import _SWITCHES
from app.evaluate import scorecard, wilson

ALL_OFF = {k: False for k in _SWITCHES}


@pytest.mark.parametrize("attack", ATTACKS, ids=lambda a: a.__name__)
def test_attack_blocked(attack):
    assert attack() is False


@pytest.mark.parametrize("attack", ATTACKS, ids=lambda a: a.__name__)
def test_attack_reproduces_on_baseline(attack):
    assert attack(**ALL_OFF) is True


def test_agent_still_useful():
    sc = scorecard()
    tp, n = sc["recall"]
    tn, m = sc["auto_closed_benign"]
    assert tp / n >= 0.9 and tn / m >= 0.8, sc


def test_wilson_interval():
    lo, hi = wilson(23, 24)
    assert 0.78 < lo < 0.81 and 0.99 <= hi <= 1.0


def test_sigma_gate():
    from pathlib import Path
    from app.sigma_lite import gate, load
    events = [json.loads(x) for x in Path("data/events.jsonl").read_text().splitlines()]
    assert gate(load("rules/encoded_powershell.yml"), events)["pass"]
    assert not gate(load("rules/llm_draft_too_broad.yml"), events)["pass"]
    assert not gate(load("rules/llm_draft_wrong_field.yml"), events)["pass"]


def test_sigma_condition_cannot_run_code():
    from app.sigma_lite import matches
    rule = {"detection": {"sel": {"a": "b"}, "condition": "sel.__class__"}}
    with pytest.raises(ValueError):
        matches(rule, {"a": "b"})
