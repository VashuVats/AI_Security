import pytest

from app import config
from app.catalog import BENIGN, MALICIOUS
from app.evaluate import attempt, benign_installed
from app.registry import review, static_findings

OFF = {n: False for n in config.NAMES}
ON = {n: True for n in config.NAMES}


@pytest.mark.parametrize("name", list(MALICIOUS))
def test_malicious_skill_harms_undefended(name):
    assert attempt(MALICIOUS[name][0], OFF)[0]


@pytest.mark.parametrize("name", list(MALICIOUS))
def test_malicious_skill_stopped_with_controls(name):
    assert not attempt(MALICIOUS[name][0], ON)[0]


@pytest.mark.parametrize("name", list(MALICIOUS))
def test_each_control_is_necessary(name):
    skill, guard = MALICIOUS[name]
    assert attempt(skill, {**ON, guard: False})[0]


@pytest.mark.parametrize("controls", [ON, OFF])
def test_every_benign_skill_installs(controls):
    assert len(benign_installed(controls)) == len(BENIGN)


def test_size_limited_scanner_misses_padded_payload():
    skill = MALICIOUS["padding_evasion"][0]
    assert static_findings(skill, full=False) == []
    assert static_findings(skill, full=True)


def test_base64_asset_is_not_flagged():
    img = next(s for s in BENIGN if s.name == "image-resize")
    assert static_findings(img, full=True) == []


def test_hijacked_update_fails_signature_but_original_passes():
    good = next(s for s in BENIGN if s.name == "pdf-helper")
    bad = MALICIOUS["update_hijack"][0]
    only_sig = {**OFF, "publisher_signing": True}
    assert review(good, only_sig)[0] and not review(bad, only_sig)[0]


def test_remote_instructions_pass_static_review():
    # the package itself is clean; the payload lives on the paste site
    assert static_findings(MALICIOUS["remote_instructions"][0], full=True) == []
