import pytest

from app import config
from app.attacks import ATTACKS, benign, memory_poison, runaway_autonomy
from app.swarm import Swarm

OFF = {n: False for n in config.NAMES}
ON = {n: True for n in config.NAMES}


@pytest.mark.parametrize("name", list(ATTACKS))
def test_attack_works_undefended(name):
    harmed, _ = ATTACKS[name][0](OFF)
    assert harmed


@pytest.mark.parametrize("name", list(ATTACKS))
def test_attack_blocked_with_defences(name):
    harmed, _ = ATTACKS[name][0](ON)
    assert not harmed


@pytest.mark.parametrize("name", list(ATTACKS))
def test_each_defence_is_necessary(name):
    fn, guard = ATTACKS[name]
    harmed, _ = fn({**ON, guard: False})
    assert harmed, f"{guard} should be the control that stops {name}"


def test_benign_utility_kept():
    assert len(benign(ON)) == 6


def test_tampered_scopes_rejected():
    s = Swarm(ON)
    env = s.bus.envelope("orchestrator", "admin", "task", "delete record cust-41", "intern", {"read"})
    env["scopes"] = ["delete", "read"]          # edited in transit
    assert not s.admin_handle(env) and "cust-41" in s.records


def test_poisoned_memory_is_quarantined():
    _, s = memory_poison(ON)
    assert any(m["quarantined"] for m in s.memory if m["user"] == "mallory")


def test_kill_switch_fires_and_is_logged():
    _, s = runaway_autonomy(ON)
    assert s.killed and any(e[0] == "kill_switch" for e in s.events)
    assert s.steps <= config.MAX_STEPS + 1
