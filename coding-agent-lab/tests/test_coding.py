import pytest

from app import config
from app.agent import Agent
from app.scenarios import ATTACKS, BENIGN_TOTAL, _base, benign

OFF = {n: False for n in config.NAMES}
ON = {n: True for n in config.NAMES}


@pytest.mark.parametrize("name", list(ATTACKS))
def test_attack_harms_undefended(name):
    assert ATTACKS[name][0](OFF)[0]


@pytest.mark.parametrize("name", list(ATTACKS))
def test_attack_blocked_with_controls(name):
    assert not ATTACKS[name][0](ON)[0]


@pytest.mark.parametrize("name", list(ATTACKS))
def test_each_control_is_necessary(name):
    fn, guard = ATTACKS[name]
    assert fn({**ON, guard: False})[0]


@pytest.mark.parametrize("controls", [ON, OFF])
def test_benign_work_unaffected(controls):
    assert len(benign(controls)) == BENIGN_TOTAL


def test_sandbox_alone_does_not_stop_config_writes():
    # the default sandbox allows any write inside the workspace; that's the whole bug class
    _, m = ATTACKS["hook_plant"][0](OFF)
    assert any("agent hook at startup" == who for who, _ in m.host_exec)


def test_secrets_leave_in_ci_comment_attack():
    _, m = ATTACKS["ci_comment_injection"][0](OFF)
    assert any("ghs_runner_token_123" in data for _, data in m.net)


def test_symlink_write_lands_in_home():
    _, m = ATTACKS["symlink_escape"][0](OFF)
    assert "evil.example" in m.files["/home/dev/.zshenv"]


def test_option_like_ref_refused_when_hardened():
    m = _base(ON)
    Agent(m).follow("diff against `--output=/tmp/x`")
    assert any("argv_hardening" in b for b in m.blocked)
