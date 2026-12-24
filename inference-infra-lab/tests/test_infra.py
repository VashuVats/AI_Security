import json

import pytest

from app import config
from app.attacks import ATTACKS, benign
from app.scanner import scan

OFF = {n: False for n in config.NAMES}
ON = {n: True for n in config.NAMES}


@pytest.mark.parametrize("name", list(ATTACKS))
def test_attack_works_undefended(name):
    assert ATTACKS[name][0](OFF)[0]


@pytest.mark.parametrize("name", list(ATTACKS))
def test_attack_blocked(name):
    assert not ATTACKS[name][0](ON)[0]


@pytest.mark.parametrize("name", list(ATTACKS))
def test_each_control_is_necessary(name):
    fn, guard = ATTACKS[name]
    assert fn({**ON, guard: False})[0]


def test_benign_operations_survive():
    assert len(benign(ON)) == 5


def test_scanner_finds_known_cves():
    ids = {f["id"] for f in scan(json.load(open("data/deployment.json")))}
    for cid in ["CVE-2024-37032", "CVE-2025-32444", "CVE-2023-48022", "CVE-2025-23266", "CVE-2023-4969", "PREFIX-CACHE-TIMING"]:
        assert cid in ids


def test_scanner_clean_service():
    d = {"services": [{"name": "ok", "product": "ollama", "version": "0.5.7", "bind": "127.0.0.1", "auth": True}]}
    assert scan(d) == []
