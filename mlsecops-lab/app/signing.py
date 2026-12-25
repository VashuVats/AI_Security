"""Model signing in the shape of the OpenSSF model-signing spec (OMS, v1.0 in 2025): hash every file
in the model directory, put the hashes in an in-toto statement, wrap it in a DSSE envelope and sign.
Production uses Sigstore keyless signing (an OIDC identity, Fulcio certificate, Rekor transparency
log) or a KMS key; here an Ed25519 key stands in so the lab runs offline.

The lesson in `scope`: signing only the weights leaves config.json, the tokenizer and its chat
template, and any custom code free to change after signing.
"""
import base64
import hashlib
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

PAYLOAD_TYPE = "application/vnd.in-toto+json"
WEIGHT_EXT = (".safetensors", ".bin", ".pt", ".pth", ".gguf", ".onnx", ".h5", ".keras", ".ckpt")


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def pae(payload_type: str, payload: bytes) -> bytes:
    """DSSE pre-authentication encoding: what is actually signed."""
    t = payload_type.encode()
    return b"DSSEv1 %d %s %d %s" % (len(t), t, len(payload), payload)


def _covered(repo, scope):
    files = sorted(p for p in repo if p != "model.sig")
    return [p for p in files if scope == "full" or p.endswith(WEIGHT_EXT)]


def statement(repo, scope="full"):
    return {"_type": "https://in-toto.io/Statement/v1",
            "subject": [{"name": p, "digest": {"sha256": sha256(repo[p])}} for p in _covered(repo, scope)],
            "predicateType": "https://model_signing/signature/v1.0",
            "predicate": {"scope": scope}}


def sign_repo(repo, key: Ed25519PrivateKey, scope="full") -> bytes:
    payload = json.dumps(statement(repo, scope), sort_keys=True).encode()
    sig = key.sign(pae(PAYLOAD_TYPE, payload))
    return json.dumps({"payloadType": PAYLOAD_TYPE, "payload": base64.b64encode(payload).decode(),
                       "signatures": [{"keyid": "acme-ml-release", "sig": base64.b64encode(sig).decode()}]}).encode()


def verify_repo(repo, pub) -> list:
    """Return a list of problems (empty = verified). Checks the signature, then every file hash,
    then that no file exists that the signature does not cover (in full scope)."""
    if "model.sig" not in repo:
        return ["no signature"]
    env = json.loads(repo["model.sig"])
    payload = base64.b64decode(env["payload"])
    try:
        pub.verify(base64.b64decode(env["signatures"][0]["sig"]), pae(env["payloadType"], payload))
    except InvalidSignature:
        return ["signature does not verify"]
    st = json.loads(payload)
    signed = {s["name"]: s["digest"]["sha256"] for s in st["subject"]}
    problems = [f"hash mismatch {p}" for p, d in signed.items() if p not in repo or sha256(repo[p]) != d]
    if st["predicate"]["scope"] == "full":
        problems += [f"unsigned file {p}" for p in repo if p != "model.sig" and p not in signed]
    return problems
