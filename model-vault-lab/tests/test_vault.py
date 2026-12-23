import pytest

from app.attacks import ATTACKS, utility
from app.config import _SWITCHES

ALL_OFF = {k: False for k in _SWITCHES}


@pytest.mark.parametrize("attack", ATTACKS, ids=lambda a: a.__name__)
def test_attack_blocked(attack):
    assert attack() is False


@pytest.mark.parametrize("attack", ATTACKS, ids=lambda a: a.__name__)
def test_attack_reproduces_on_baseline(attack):
    assert attack(**ALL_OFF) is True


@pytest.mark.parametrize("attack,switch", [
    ("debug_enclave", "DEBUG_CHECK"), ("stale_firmware", "TCB_CHECK"), ("key_swap", "KEY_BINDING"),
    ("forged_report", "CHAIN_CHECK"), ("tampered_loader", "MEASUREMENT_CHECK"), ("host_memory_dump", "CONFIDENTIAL_COMPUTE")])
def test_each_attestation_check_is_load_bearing(attack, switch):
    # with only this one check off, its attack works again: every line of the policy matters
    from app import attacks
    assert getattr(attacks, attack)(**{switch: False}) is True


def test_legit_deploy_still_works():
    u = utility()
    assert u["deploys"] and u["serves"] and u["clean_pickle_ok"], u


def test_kbs_logs_every_decision():
    from app.deploy import deploy, setup
    lab = setup()
    deploy(lab)
    deploy(lab, config={"debug": True, "egress": "none"})
    assert [x["ok"] for x in lab.kbs.log] == [True, False]
    assert "debug" in lab.kbs.log[1]["why"][0]


def test_pickle_scanner_flags_reduce_payload():
    from app import artifacts as A
    assert A.scan_pickle(A.make_malicious_pickle(b"x"))
    assert A.scan_pickle(A.make_clean_pickle(b"x")) == []
