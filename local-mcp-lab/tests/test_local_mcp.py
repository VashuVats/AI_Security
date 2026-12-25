import pytest

from app import config
from app.laptop import Laptop, Request
from app.scenarios import ATTACKS, BENIGN_TOTAL, READ_CREDS, benign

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
def test_ordinary_actions_work(controls):
    assert len(benign(controls)) == BENIGN_TOTAL


def test_loopback_bind_does_not_stop_the_browser():
    # 'it only listens on localhost' is not a defence against a page in your own browser
    only_bind = {**OFF, "loopback_bind": True}
    assert ATTACKS["dns_rebinding"][0](only_bind)[0] and ATTACKS["inspector_drive_by"][0](only_bind)[0]


def test_host_check_alone_does_not_stop_a_lan_attacker():
    only_origin = {**OFF, "origin_validation": True}
    assert ATTACKS["lan_exposure"][0](only_origin)[0]


def test_inspector_token_is_random_per_run():
    assert Laptop(ON).inspector_token != Laptop(ON).inspector_token


def test_rebinding_blocked_by_host_header():
    lp = Laptop({**OFF, "origin_validation": True})
    lp.deliver(Request("browser", "http://rebind.evil.example:3000/mcp", "rebind.evil.example:3000", body=READ_CREDS), 3000)
    assert any("Host" in b for b in lp.blocked)
