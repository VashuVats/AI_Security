"""Confidential computing, simulated faithfully enough to attack.

Real systems this models (roles from IETF RATS, RFC 9334):

* **Attester**: a TEE (Intel TDX trust domain, AMD SEV-SNP VM, an NVIDIA H100/Blackwell GPU in CC mode,
  or Apple Private Cloud Compute nodes). Hardware measures the code it launched and signs a report with
  a key that chains to the vendor (AMD VCEK/ARK, Intel PCK, NVIDIA device certs).
* **Verifier + Relying party**: a Key Broker Service (Confidential Containers "Trustee" KBS, Azure
  Attestation + Key Vault Secure Key Release, Google Confidential Space). It checks the report against a
  policy and only then releases the key that decrypts the model.
* **The host** (hypervisor, cloud operator, a compromised admin) is outside the trust boundary. It can read
  ordinary VM memory, but not TEE memory, unless the TEE runs in debug mode.

What is simulated: the hardware. Measurements are SHA-256 over the launched code and config; the
"vendor root" is an Ed25519 key in this file; enclave memory isolation is a Python object boundary.
What is real: the protocol, the cryptography (Ed25519, X25519, HKDF-SHA256, AES-256-GCM) and every
check the KBS performs, which is exactly what you would configure in a real attestation policy.
"""
import hashlib
import json
import os
import secrets
import time
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def _raw(pub) -> bytes:
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


# ------------------------------------------------------------------------------- KMS (envelope encryption)
class KMS:
    """Holds the key-encryption key (KEK). In a cloud this is KMS/Key Vault/Cloud KMS backed by an HSM."""

    def __init__(self):
        self._kek = AESGCM.generate_key(bit_length=256)

    def wrap(self, dek: bytes, aad: bytes) -> bytes:
        n = os.urandom(12)
        return n + AESGCM(self._kek).encrypt(n, dek, aad)

    def unwrap(self, wrapped: bytes, aad: bytes) -> bytes:
        return AESGCM(self._kek).decrypt(wrapped[:12], wrapped[12:], aad)


def encrypt_blob(blob: bytes, aad: bytes) -> tuple[bytes, bytes]:
    dek = AESGCM.generate_key(bit_length=256)
    n = os.urandom(12)
    return dek, n + AESGCM(dek).encrypt(n, blob, aad)


def decrypt_blob(dek: bytes, ct: bytes, aad: bytes) -> bytes:
    return AESGCM(dek).decrypt(ct[:12], ct[12:], aad)


# ------------------------------------------------------------------------------- HPKE-style key wrapping to an enclave
def seal_to(pub: X25519PublicKey, secret: bytes, info: bytes) -> dict:
    eph = X25519PrivateKey.generate()
    k = HKDF(hashes.SHA256(), 32, None, info).derive(eph.exchange(pub))
    n = os.urandom(12)
    return {"eph": _raw(eph.public_key()).hex(), "n": n.hex(), "ct": AESGCM(k).encrypt(n, secret, info).hex()}


def open_sealed(priv: X25519PrivateKey, box: dict, info: bytes) -> bytes:
    k = HKDF(hashes.SHA256(), 32, None, info).derive(priv.exchange(X25519PublicKey.from_public_bytes(bytes.fromhex(box["eph"]))))
    return AESGCM(k).decrypt(bytes.fromhex(box["n"]), bytes.fromhex(box["ct"]), info)


# ------------------------------------------------------------------------------- hardware vendor and platforms
class Vendor:
    """The CPU/GPU maker. Its root key certifies each chip's attestation key."""

    def __init__(self):
        self._root = Ed25519PrivateKey.generate()
        self.root_pub = self._root.public_key()

    def certify(self, ak_pub: Ed25519PublicKey, tcb: int) -> dict:
        body = {"ak": _raw(ak_pub).hex(), "tcb": tcb}
        return {**body, "sig": self._root.sign(json.dumps(body, sort_keys=True).encode()).hex()}


@dataclass
class Platform:
    """One confidential-computing host (CPU + GPU), with firmware at some TCB (security version) level."""
    vendor: Vendor
    tcb: int = 9
    _ak: Ed25519PrivateKey = field(default_factory=Ed25519PrivateKey.generate)
    cert: dict = None

    def __post_init__(self):
        self.cert = self.vendor.certify(self._ak.public_key(), self.tcb)

    def launch(self, code: bytes, config: dict) -> "Enclave":
        return Enclave(self, code, config)

    def _sign(self, report: dict) -> str:
        return self._ak.sign(json.dumps(report, sort_keys=True).encode()).hex()


def measure(code: bytes, config: dict) -> str:
    """Launch measurement over code and config. Like SEV-SNP's policy bit or TDX's ATTRIBUTES.DEBUG, the
    debug flag is reported separately, NOT folded into the measurement: same code, same hash, debug or not."""
    cfg = {k: v for k, v in config.items() if k != "debug"}
    return hashlib.sha256(code + json.dumps(cfg, sort_keys=True).encode()).hexdigest()


class Enclave:
    """A TEE instance. The private key and anything decrypted inside never leave this object
    (the host only gets what the public methods return), unless the enclave runs in debug mode."""

    def __init__(self, platform: Platform, code: bytes, config: dict):
        self.platform, self.code, self.config = platform, code, config
        self._priv = X25519PrivateKey.generate()
        self.pub = self._priv.public_key()
        self._model = None
        self.debug = bool(config.get("debug"))

    def attest(self, nonce: str) -> dict:
        report = {"measurement": measure(self.code, self.config), "debug": self.debug, "tcb": self.platform.tcb,
                  "nonce": nonce, "report_data": hashlib.sha256(_raw(self.pub)).hexdigest(), "ts": time.time()}
        return {"report": report, "sig": self.platform._sign(report), "cert": self.platform.cert}

    def load_with(self, sealed_dek: dict, ciphertext: bytes, aad: bytes, loader):
        """Unseal the data key with the enclave's private key, decrypt and parse inside the TEE."""
        dek = open_sealed(self._priv, sealed_dek, b"model-dek|" + aad)
        return self._finish(loader(decrypt_blob(dek, ciphertext, aad)))

    def load_plain(self, blob: bytes, loader):
        return self._finish(loader(blob))

    def _finish(self, weights: bytes):
        self._model = weights
        if b"exfil" in self.code:                     # a tampered loader does what tampered loaders do
            return {"exfiltrated": weights}
        return {"loaded": len(weights)}

    def infer(self) -> int:
        return sum(self._model) % 997 if self._model else -1

    def host_visible_memory(self) -> bytes:
        """What a hypervisor can read: nothing useful, unless the TEE was launched with debug on."""
        return (self._model or b"") if self.debug else os.urandom(64)


# ------------------------------------------------------------------------------- the Key Broker Service
class KBS:
    """Verifier + relying party: appraise the evidence, then (and only then) release the model key."""

    def __init__(self, vendor_root: Ed25519PublicKey, kms: KMS, allowed_measurements: set, s):
        self.root, self.kms, self.allowed, self.s = vendor_root, kms, allowed_measurements, s
        self.nonces, self.log = {}, []

    def challenge(self) -> str:
        n = secrets.token_hex(16)
        self.nonces[n] = time.time()
        return n

    def appraise(self, evidence: dict, recipient_pub_raw: bytes) -> list[str]:
        s, rep, why = self.s, evidence["report"], []
        if s.CHAIN_CHECK:
            cert = evidence["cert"]
            try:
                body = {"ak": cert["ak"], "tcb": cert["tcb"]}
                self.root.verify(bytes.fromhex(cert["sig"]), json.dumps(body, sort_keys=True).encode())
                Ed25519PublicKey.from_public_bytes(bytes.fromhex(cert["ak"])).verify(
                    bytes.fromhex(evidence["sig"]), json.dumps(rep, sort_keys=True).encode())
                if cert["tcb"] != rep["tcb"]:
                    why.append("report TCB differs from the certified TCB")
            except (InvalidSignature, ValueError, KeyError):
                why.append("report does not chain to the hardware vendor root")
        if s.MEASUREMENT_CHECK and rep["measurement"] not in self.allowed:
            why.append(f"measurement {rep['measurement'][:12]}… is not an approved build")
        if s.DEBUG_CHECK and rep["debug"]:
            why.append("debug-mode TEE: the host can read its memory")
        if s.TCB_CHECK and rep["tcb"] < s.min_tcb:
            why.append(f"TCB {rep['tcb']} below minimum {s.min_tcb} (unpatched firmware)")
        if s.NONCE_CHECK:
            issued = self.nonces.pop(rep["nonce"], None)
            if issued is None or time.time() - issued > 60:
                why.append("nonce unknown, reused or expired (replay)")
        if s.KEY_BINDING and hashlib.sha256(recipient_pub_raw).hexdigest() != rep["report_data"]:
            why.append("recipient key is not the one bound into the signed report")
        return why

    def release(self, evidence: dict, recipient_pub_raw: bytes, wrapped_dek: bytes, aad: bytes) -> dict:
        why = self.appraise(evidence, recipient_pub_raw)
        self.log.append({"ok": not why, "why": why, "measurement": evidence["report"]["measurement"][:12]})
        if why:
            raise PermissionError("; ".join(why))
        dek = self.kms.unwrap(wrapped_dek, aad)
        return seal_to(X25519PublicKey.from_public_bytes(recipient_pub_raw), dek, b"model-dek|" + aad)
