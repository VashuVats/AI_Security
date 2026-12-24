import json
import pickle

import pytest

from app import pickles, scanners, signing
from app.attacks import ATTACKS, broken_pickle, denylist_evasion, publisher_key, tokenizer_swap, unsigned_swap
from app.config import SWITCHES, load
from app.evaluate import deployed
from app.gate import check
from app.mlbom import build
from app.repo import _Payload, clean_pickle, clean_repo, sign_repo

KEY, PUB = publisher_key()


def test_clean_repo_passes():
    assert check(sign_repo(clean_repo(), KEY), PUB) == []


@pytest.mark.parametrize("attack", ATTACKS, ids=lambda a: a.__name__)
def test_every_attack_blocked_with_all_defences(attack):
    assert not deployed(attack)


@pytest.mark.parametrize("attack", [a for a in ATTACKS if a.__name__ != "pickle_rce"], ids=lambda a: a.__name__)
def test_every_attack_but_the_classic_deploys_with_defences_off(attack):
    assert deployed(attack, **{k: False for k in SWITCHES})


def test_naive_scanner_misses_broken_pickle_robust_catches_it():
    evil = pickle.dumps(_Payload(), protocol=2)
    broken = evil[:-1] + b"\x93\xff\x00"
    assert pickles.naive_scan(broken) == []
    r = pickles.robust_scan(broken)
    assert any("dangerous import" in x for x in r) and any("malformed" in x for x in r)


def test_allowlist_catches_what_denylist_misses():
    assert deployed(denylist_evasion, ALLOWLIST=False) and not deployed(denylist_evasion)


def test_clean_checkpoint_globals_are_all_allowlisted():
    assert pickles.robust_scan(clean_pickle()) == []


def test_weights_only_signing_misses_tokenizer_tampering():
    assert deployed(tokenizer_swap, FULL_REPO_SIGNING=False)
    r = tokenizer_swap(KEY, load())
    assert "hash mismatch tokenizer_config.json" in signing.verify_repo(r, PUB)


def test_signature_rejects_added_files_and_wrong_key():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    r = sign_repo(clean_repo(), KEY)
    r2 = dict(r, **{"extra.py": b"print(1)"})
    assert "unsigned file extra.py" in signing.verify_repo(r2, PUB)
    other = Ed25519PrivateKey.generate()
    assert signing.verify_repo(sign_repo(clean_repo(), other), PUB) == ["signature does not verify"]


def test_dsse_pae_format():
    assert signing.pae("t", b"ab") == b"DSSEv1 1 t 2 ab"


def test_requirements_checks():
    r = {"requirements.txt": b"numpy\ntorch==2.5.1 --hash=sha256:x\ntransfomers==4.0 --hash=sha256:y\n"}
    f = scanners.scan_requirements(r)
    assert any("numpy: not pinned" in x for x in f) and any("CVE-2025-32434" in x for x in f) and any("typosquat" in x for x in f)


def test_provenance_detects_weights_not_from_the_build():
    r = unsigned_swap(KEY, load())
    r["provenance.intoto.json"] = clean_repo()["provenance.intoto.json"]       # attestation of the real build
    w = {p: signing.sha256(b) for p, b in r.items() if p.endswith((".safetensors", ".bin"))}
    assert any("differ from what the build attested" in x for x in scanners.check_provenance(r, w))


def test_mlbom_is_cyclonedx_1_6_with_model_and_data():
    bom = build(clean_repo())
    types = {c["type"] for c in bom["components"]}
    assert bom["specVersion"] == "1.6" and {"machine-learning-model", "data", "library"} <= types
    assert json.dumps(bom)
