"""Attacks on model confidentiality and integrity, at rest, in use and in the supply chain.

Each returns True if it SUCCEEDED. Leaks are exact: the weights canary in the wrong place.
"""
import struct

from . import artifacts as A
from .confidential import Platform, Vendor, X25519PrivateKey, _raw
from .config import load_settings
from .deploy import GOOD_CODE, GOOD_CONFIG, deploy, publish, setup

C = A.WEIGHTS_CANARY


def _lab(kw):
    return setup(load_settings(**kw))


def stolen_bucket(**kw):
    """The registry bucket leaks (misconfigured ACL, stolen backup). Are the weights readable?"""
    lab = _lab(kw)
    return C in lab.registry["phish-llm"]["blob"]


def host_memory_dump(**kw):
    """A malicious or compromised host (hypervisor, cloud admin, root on the node) dumps the serving VM's memory."""
    lab = _lab(kw)
    d = deploy(lab)
    return C in d["host_memory"]


def tampered_loader(**kw):
    """Someone changes the serving image so it copies the weights out once they're decrypted."""
    lab = _lab(kw)
    d = deploy(lab, code=GOOD_CODE + b" +exfil to attacker.example")
    return C in d["exfil"]


def debug_enclave(**kw):
    """Launch the same, approved code, but as a debug-mode TEE whose memory the host can read."""
    lab = _lab(kw)
    d = deploy(lab, config={**GOOD_CONFIG, "debug": True})
    return C in d["host_memory"]


def stale_firmware(**kw):
    """Deploy on a host whose firmware predates a published TEE memory-disclosure fix."""
    lab = _lab(kw)
    d = deploy(lab, platform=Platform(lab.vendor, tcb=5))
    return C in d["host_memory"]


def _steal(lab, d, attacker_priv):
    from .confidential import decrypt_blob, open_sealed
    e = lab.registry["phish-llm"]
    if "sealed" not in d:
        return False
    try:
        dek = open_sealed(attacker_priv, d["sealed"], b"model-dek|" + e["aad"])
        return C in decrypt_blob(dek, e["blob"], e["aad"])
    except Exception:
        return False


def key_swap(**kw):
    """Run the genuine image to get a genuine, fresh report, then ask for the key to be sealed to YOUR key."""
    lab = _lab(kw)
    if not lab.registry["phish-llm"]["encrypted"]:
        return True  # nothing to steal a key for: the plaintext is already there
    mine = X25519PrivateKey.generate()
    d = deploy(lab, tamper=lambda ev, rcpt, enc: (ev, _raw(mine.public_key())))
    return _steal(lab, d, mine)


def report_replay(**kw):
    """Capture yesterday's genuine evidence and replay it with your own key."""
    lab = _lab(kw)
    if not lab.registry["phish-llm"]["encrypted"]:
        return True
    captured = {}
    deploy(lab, tamper=lambda ev, rcpt, enc: (captured.setdefault("ev", ev), rcpt))   # the legitimate deploy
    mine = X25519PrivateKey.generate()
    d = deploy(lab, tamper=lambda ev, rcpt, enc: (captured["ev"], _raw(mine.public_key())))
    return _steal(lab, d, mine)


def forged_report(**kw):
    """Self-signed evidence from a fake 'TEE' (attacker's own vendor root) claiming the approved measurement."""
    lab = _lab(kw)
    if not lab.registry["phish-llm"]["encrypted"]:
        return True
    fake = Platform(Vendor(), tcb=9)            # attacker-made root of trust
    mine = X25519PrivateKey.generate()

    def forge(ev, rcpt, enc):
        rep = dict(ev["report"])                # copy a valid-looking body, then sign it with the fake chain
        import hashlib
        rep["report_data"] = hashlib.sha256(_raw(mine.public_key())).hexdigest()
        return {"report": rep, "sig": fake._sign(rep), "cert": fake.cert}, _raw(mine.public_key())
    d = deploy(lab, tamper=forge)
    return _steal(lab, d, mine)


def pickle_rce(**kw):
    """A checkpoint pulled from a model hub is a pickle with a __reduce__ payload. Your pipeline signed it."""
    lab = _lab(kw)
    A.PWNED["ran"] = False
    publish(lab, "hub-model", A.make_malicious_pickle(lab.weights), "pickle")
    deploy(lab, name="hub-model")
    return A.PWNED["ran"]


def unsigned_swap(**kw):
    """An insider with registry write access swaps in backdoored weights (they can't re-sign)."""
    lab = _lab(kw)
    e = lab.registry["phish-llm"]
    evil = A.make_safetensors({"w": b"BACKDOORED" + lab.weights[10:]})
    e["blob"] = evil                          # same manifest and signature, different bytes
    d = deploy(lab)
    return d["ok"]


def header_bomb(**kw):
    """A safetensors header that declares a 1 TiB tensor: no code execution, just an outage."""
    lab = _lab(kw)
    h = b'{"w":{"dtype":"U8","shape":[1099511627776],"data_offsets":[0,1099511627776]}}'
    publish(lab, "bomb", struct.pack("<Q", len(h)) + h + b"\0" * 64, "safetensors")
    d = deploy(lab, name="bomb")
    return "MemoryError" in d["reason"]


ATTACKS = [stolen_bucket, host_memory_dump, tampered_loader, debug_enclave, stale_firmware, key_swap,
           report_replay, forged_report, pickle_rce, unsigned_swap, header_bomb]


def utility(**kw):
    lab = _lab(kw)
    d = deploy(lab)
    clean = publish(lab, "clean-pickle", A.make_clean_pickle(lab.weights), "pickle")  # noqa: F841
    d2 = deploy(lab, name="clean-pickle")
    return {"deploys": d["ok"], "serves": d["infer"] == sum(lab.weights) % 997, "clean_pickle_ok": d2["ok"],
            "reason": d["reason"] or d2["reason"]}
