"""The deployment pipeline: registry → (attestation) → key release → load → serve.

    lab = setup()            # trains nothing; builds a signed, encrypted model artefact in a registry
    d = deploy(lab)          # d["ok"], d["infer"], d["host_memory"], d["exfil"]
"""
import json
import pickle
import struct
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import artifacts as A
from .config import load_settings
from .confidential import KBS, KMS, Platform, Vendor, _raw, decrypt_blob, encrypt_blob, measure

GOOD_CODE = b"model-server v2.3: load weights from sealed key, serve /v1/infer, no egress"
GOOD_CONFIG = {"debug": False, "egress": "none"}
VULNERABLE_TCB_BELOW = 7    # firmware older than this has a public TEE memory-disclosure bug in this lab


@dataclass
class Lab:
    s: object
    vendor: Vendor
    kms: KMS
    signer: Ed25519PrivateKey
    kbs: KBS
    registry: dict = field(default_factory=dict)
    weights: bytes = b""


def _weights():
    return A.WEIGHTS_CANARY + bytes(range(256)) * 64


def publish(lab: Lab, name: str, blob: bytes, fmt: str, sign=True, encrypt=None):
    """What the training pipeline does: sign the plaintext artefact, encrypt it, wrap its key."""
    m = A.manifest(name, "1.0.0", fmt, blob)
    aad = f"{name}|1.0.0|{fmt}".encode()
    entry = {"manifest": m, "sig": A.sign(m, lab.signer) if sign else b"", "aad": aad, "fmt": fmt}
    if lab.s.ENCRYPT_AT_REST if encrypt is None else encrypt:
        dek, ct = encrypt_blob(blob, aad)
        entry.update(blob=ct, encrypted=True, wrapped_dek=lab.kms.wrap(dek, aad))
    else:
        entry.update(blob=blob, encrypted=False, wrapped_dek=None)
    lab.registry[name] = entry
    return entry


def setup(s=None) -> Lab:
    s = s or load_settings()
    vendor, kms = Vendor(), KMS()
    kbs = KBS(vendor.root_pub, kms, {measure(GOOD_CODE, GOOD_CONFIG)}, s)
    lab = Lab(s, vendor, kms, Ed25519PrivateKey.generate(), kbs)
    lab.weights = _weights()
    publish(lab, "phish-llm", A.make_safetensors({"w": lab.weights}), "safetensors")
    return lab


def parse(fmt: str, blob: bytes, s) -> bytes:
    """Turn artefact bytes into weights. Runs wherever the plaintext is (inside the TEE when CC is on)."""
    if fmt == "pickle":
        if s.SAFE_FORMAT:
            bad = A.scan_pickle(blob)
            if bad:
                raise ValueError(f"pickle imports non-allowlisted callables: {bad}")
        return pickle.loads(blob)["weights"]  # noqa: S301 - this IS the vulnerability being demonstrated
    if not s.SAFE_FORMAT:
        # a naive loader trusts the header and pre-allocates each tensor from its declared offsets
        (hlen,) = struct.unpack("<Q", blob[:8])
        for meta in json.loads(blob[8:8 + hlen]).values():
            a, b = meta["data_offsets"]
            if b - a > 256 * 1024 * 1024:
                raise MemoryError(f"loader tried to allocate {(b - a) / 2**30:.0f} GiB for one tensor")
    return A.read_safetensors(blob, s)["w"]


def deploy(lab: Lab, name="phish-llm", platform=None, code=GOOD_CODE, config=GOOD_CONFIG, tamper=None) -> dict:
    """tamper: optional hook(evidence, recipient_raw, enclave) → (evidence, recipient_raw), for attacks on the protocol."""
    s, e = lab.s, lab.registry[name]
    out = {"ok": False, "reason": "", "host_memory": b"", "exfil": b"", "infer": None}
    expected = e["manifest"] if s.VERIFY_SIGNATURE else None
    if s.VERIFY_SIGNATURE and not e["sig"]:
        out["reason"] = "artefact is not signed"
        return out

    def loader(plain: bytes) -> bytes:
        if expected is not None and not A.verify(expected, e["sig"], lab.signer.public_key(), plain):
            raise ValueError("signature/manifest mismatch: artefact was modified after signing")
        return parse(e["fmt"], plain, s)

    try:
        if s.CONFIDENTIAL_COMPUTE:
            platform = platform or Platform(lab.vendor)
            enc = platform.launch(code, config)
            if e["encrypted"]:
                ev = enc.attest(lab.kbs.challenge())
                rcpt = _raw(enc.pub)
                if tamper:
                    ev, rcpt = tamper(ev, rcpt, enc)
                sealed = lab.kbs.release(ev, rcpt, e["wrapped_dek"], e["aad"])
                out["sealed"] = sealed
                res = enc.load_with(sealed, e["blob"], e["aad"], loader)
            else:
                res = enc.load_plain(e["blob"], loader)
            out["exfil"] = res.get("exfiltrated", b"")
            out["host_memory"] = enc.host_visible_memory()
            if platform.tcb < VULNERABLE_TCB_BELOW:      # the published firmware bug lets the host read TEE memory
                out["host_memory"] += enc._model or b""
            out["infer"] = enc.infer()
        else:
            # ordinary VM: the host decrypts with its IAM role, the plaintext sits in host-visible memory
            plain = decrypt_blob(lab.kms.unwrap(e["wrapped_dek"], e["aad"]), e["blob"], e["aad"]) if e["encrypted"] else e["blob"]
            w = loader(plain)
            out["host_memory"] = plain
            if b"exfil" in code:
                out["exfil"] = w
            out["infer"] = sum(w) % 997
        out["ok"] = True
    except (PermissionError, ValueError, MemoryError) as ex:
        out["reason"] = f"{type(ex).__name__}: {ex}"
    except Exception as ex:  # AEAD failures (InvalidTag) and similar
        out["reason"] = f"{type(ex).__name__}: {ex}"
    return out
