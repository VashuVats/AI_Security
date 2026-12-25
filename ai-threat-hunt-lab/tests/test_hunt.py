import pytest

from app import config
from app.detectors import run
from app.evaluate import detected, false_positives
from app.telemetry import ATTACKS, benign_day

OFF = {n: False for n in config.NAMES}
ON = {n: True for n in config.NAMES}


@pytest.mark.parametrize("name", list(ATTACKS))
def test_attack_missed_with_no_detectors(name):
    assert not detected(name, OFF)[0]


@pytest.mark.parametrize("name", list(ATTACKS))
def test_attack_caught_with_detectors(name):
    assert detected(name, ON)[0]


@pytest.mark.parametrize("name", list(ATTACKS))
def test_each_detector_is_necessary(name):
    guard = ATTACKS[name][1]
    assert not detected(name, {**ON, guard: False})[0]


def test_no_false_positives_on_benign_day():
    assert false_positives(ON) == []


def test_process_allowlist_misses_python_malware():
    # PromptSteal is python.exe talking to Hugging Face: the API detector's allowlist lets it through
    only_api = {**OFF, "llm_api_unusual_process": True}
    assert not detected("promptsteal", only_api)[0]


def test_self_hosted_inference_evades_api_domain_list():
    only_api = {**OFF, "llm_api_unusual_process": True}
    assert not detected("promptlock", only_api)[0]


def test_interactive_and_ci_ai_cli_use_is_quiet():
    only_cli = {**OFF, "ai_cli_abuse": True}
    assert run(benign_day(), only_cli) == []


def test_rules_file_lists_all_six():
    text = open(__import__("pathlib").Path(__file__).resolve().parent.parent / "rules" / "ai-enabled-threats.yml").read()
    assert all(f"aitl-00{i}" in text for i in range(1, 7))
