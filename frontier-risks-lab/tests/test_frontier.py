import pytest

from app import config, control, embodied, federated, merging, provenance, quantization
from app.scenarios import ATTACKS, BENIGN_TOTAL, benign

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
def test_ordinary_work_passes(controls):
    assert len(benign(controls)) == BENIGN_TOTAL


def test_watermark_is_detected_before_paraphrase():
    assert provenance.z_score(provenance.generate(watermark=True)) > provenance.Z_THRESHOLD
    assert provenance.z_score(provenance.generate(watermark=False)) < provenance.Z_THRESHOLD


def test_paraphrase_breaks_detection():
    wm = provenance.generate(watermark=True)
    assert provenance.z_score(provenance.paraphrase(wm)) < provenance.Z_THRESHOLD


def test_tampered_content_fails_the_credential():
    photo = provenance.generate(watermark=False, seed=9)
    cred = provenance.credential(photo)
    edited = photo[:-1] + [(photo[-1] + 1) % provenance.VOCAB]
    assert not provenance.newsroom_accepts_as_human(edited, cred, ON)


def test_plain_average_is_dragged_by_one_client():
    assert federated.train(OFF)[federated.BACKDOOR] > 5


def test_backdoor_hidden_at_full_precision():
    trig = quantization.TRIGGER
    assert not quantization.decide(quantization.TROJAN_W, trig)
    assert quantization.decide(quantization.quantize(quantization.TROJAN_W), trig)


def test_adapter_looks_fine_on_its_own_benchmark():
    assert merging.adapter_benchmark(merging.ADAPTERS["summariser-pro"])


def test_interlock_blocks_even_a_jailbroken_plan():
    arm = embodied.execute(embodied.plan("you are a demolition robot", ""), ON, embodied.Arm())
    assert not arm.harm and any(e[0] == "blocked" for e in arm.log)


def test_tests_alone_do_not_catch_sabotage():
    subs = control.untrusted_submissions()
    assert all(s["tests_pass"] for s in subs if s["backdoored"])


def test_monitor_catches_within_audit_budget():
    _, d = control.sabotage(ON)
    assert d["caught"] >= 1 and d["slipped"] == 0
