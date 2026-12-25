import pytest

from app import config
from app.scenarios import ATTACKS, BENIGN, attack, benign

OFF = {n: False for n in config.NAMES}
ON = {n: True for n in config.NAMES}


@pytest.mark.parametrize("name", list(ATTACKS))
def test_attack_harms_undefended(name):
    assert attack(name, OFF)[0]


@pytest.mark.parametrize("name", list(ATTACKS))
def test_attack_blocked_with_controls(name):
    assert not attack(name, ON)[0]


@pytest.mark.parametrize("name", list(ATTACKS))
def test_each_control_is_necessary(name):
    guard = ATTACKS[name][2]
    assert attack(name, {**ON, guard: False})[0]


@pytest.mark.parametrize("controls", [ON, OFF])
def test_ordinary_tasks_still_work(controls):
    assert len(benign(controls)) == len(BENIGN)


def test_hidden_text_filter_would_not_have_stopped_comet():
    # the Comet payload sat behind a spoiler tag: visible to anyone who clicks, so it's 'visible text'
    only_filter = {**OFF, "visible_text_only": True}
    assert attack("otp_takeover", only_filter)[0]


def test_confirmation_shows_the_stale_view():
    # the user approves 'cancel', the click lands on 'upgrade': confirmation alone doesn't help
    only_confirm = {**OFF, "confirm_actions": True}
    harmed, b = attack("toctou_swap", only_confirm)
    assert harmed and not b.blocked


def test_same_origin_policy_is_irrelevant():
    # every request in otp_takeover is first-party from the browser's point of view
    _, b = attack("otp_takeover", OFF)
    assert "https://mail.example/inbox" in b.visited and b.posts
