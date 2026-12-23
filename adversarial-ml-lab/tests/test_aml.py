import pytest

from app.attacks import ATTACKS, utility
from app.config import _SWITCHES

ALL_OFF = {k: False for k in _SWITCHES}


@pytest.mark.parametrize("attack", ATTACKS, ids=lambda a: a.__name__)
def test_attack_fails_with_defences_on(attack):
    r = attack()
    assert r["success"] is False, r


@pytest.mark.parametrize("attack", ATTACKS, ids=lambda a: a.__name__)
def test_attack_works_on_baseline(attack):
    r = attack(**ALL_OFF)
    assert r["success"] is True, r


def test_detector_is_still_useful_with_defences_on():
    u = utility()
    assert u["auc"] >= 0.93 and u["tpr_at_1pct_fpr"] >= 0.8 and u["fpr"] <= 0.03, u


def test_rate_limit_alone_does_not_stop_evasion():
    # the lesson in one assertion: 3 queries per URL is plenty against an undefended model
    from app.attacks import evasion
    r = evasion(**{**ALL_OFF, "RATE_LIMIT": True})
    assert r["success"] is True and r["queries"] <= 301, r
