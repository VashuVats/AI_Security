"""Walk through one attestation-gated deployment, printing each step (good for a live demo).

    python -m app.demo            # the happy path
    python -m app.demo --debug    # the same code launched as a debug TEE: watch the KBS refuse
    python -m app.demo --tcb 5    # an unpatched host
"""
import sys

from .confidential import Platform, _raw
from .deploy import GOOD_CODE, GOOD_CONFIG, setup


def main(argv):
    lab = setup()
    e = lab.registry["phish-llm"]
    print("1. Registry holds:", f"{len(e['blob'])} bytes of AES-256-GCM ciphertext,",
          "a KMS-wrapped data key, and a signed manifest", e["manifest"]["sha256"][:16] + "…")
    tcb = int(argv[argv.index("--tcb") + 1]) if "--tcb" in argv else 9
    cfg = {**GOOD_CONFIG, "debug": "--debug" in argv}
    enc = Platform(lab.vendor, tcb=tcb).launch(GOOD_CODE, cfg)
    print(f"2. Host launches the model server in a TEE (tcb={tcb}, debug={cfg['debug']}).")
    nonce = lab.kbs.challenge()
    print("3. KBS issues a fresh challenge:", nonce)
    ev = enc.attest(nonce)
    r = ev["report"]
    print(f"4. TEE returns signed evidence: measurement={r['measurement'][:16]}… tcb={r['tcb']} debug={r['debug']}"
          f" report_data=sha256(enclave key)={r['report_data'][:16]}…")
    try:
        sealed = lab.kbs.release(ev, _raw(enc.pub), e["wrapped_dek"], e["aad"])
    except PermissionError as ex:
        print("5. KBS REFUSES:", ex)
        return
    print("5. KBS appraisal passed: chain → vendor root, measurement approved, not debug, TCB ≥ min, nonce fresh,"
          " key bound. Data key sealed to the enclave's X25519 key (HPKE-style).")
    from .deploy import parse
    enc.load_with(sealed, e["blob"], e["aad"], lambda p: parse("safetensors", p, lab.s))
    print("6. Inside the TEE: unseal key → decrypt → verify → parse safetensors. Inference result:", enc.infer())
    print("7. What the host can read of TEE memory:", enc.host_visible_memory()[:24], "(random-looking, no weights)")


if __name__ == "__main__":
    main(sys.argv[1:])
