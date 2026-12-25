import pytest

from app import config
from app.scanner import RULES, scan
from app.scenarios import ATTACKS, BENIGN_TOTAL, benign
from app.studybuddy import App, user

OFF = {n: False for n in config.NAMES}
ON = {n: True for n in config.NAMES}


@pytest.mark.parametrize("name", list(ATTACKS))
def test_exploit_works_as_generated(name):
    assert ATTACKS[name][0](OFF)[0]


@pytest.mark.parametrize("name", list(ATTACKS))
def test_exploit_fails_when_fixed(name):
    assert not ATTACKS[name][0](ON)[0]


@pytest.mark.parametrize("name", list(ATTACKS))
def test_each_fix_is_necessary(name):
    fn, guard = ATTACKS[name]
    assert fn({**ON, guard: False})[0]


def test_user_journeys_work_when_fixed():
    assert len(benign(ON)) == BENIGN_TOTAL


def test_generated_search_breaks_on_apostrophes():
    # the same bug that makes it injectable makes it fail for real users
    assert "error" in App(OFF).search("O'Brien")


def test_generated_admin_check_locks_out_the_admin():
    assert App(OFF).admin_export(user(1, admin=True)) == {"error": "forbidden"}


def test_gate_flags_every_rule_on_generated_app():
    assert {r for r, _ in scan(App(OFF))} == {r.__name__ for r in RULES}


def test_gate_is_clean_on_fixed_app():
    assert scan(App(ON)) == []


@pytest.mark.parametrize("name", list(ATTACKS))
def test_gate_catches_each_flaw_alone(name):
    guard = ATTACKS[name][1]
    assert scan(App({**ON, guard: False}))
