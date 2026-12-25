# model-vault-lab: protect model weights at rest, in use and in the supply chain

> **Deep dive:** [DEEP_DIVE.md](DEEP_DIVE.md) runs this lab as a realistic engagement, with a guided walkthrough, six graded challenges (bronze, silver, gold; 100 points with time estimates), a scoring band, a write-up rubric and instructor notes.

**Hands-on lab for:** Academy Level 11 (guardrails, red teaming and production: the chapters on the
model supply chain and *confidential computing*), Attack Range Module 18 (production AI security,
lab 18.10 "Attest before you decrypt"), Field Manual "Confidential computing for AI", and the AI TPRM
questions on how a vendor protects your data in use.

Model weights and the prompts sent to them are worth stealing. Three layers protect them:

| State | Threat | Control |
|---|---|---|
| **At rest** (registry, bucket, backup) | a leaked bucket | envelope encryption: AES-256-GCM data key per artefact, wrapped by a KMS key |
| **In use** (decrypted in RAM, on the GPU) | the host: hypervisor, cloud operator, compromised root | **confidential computing**: run inside a TEE (Intel TDX, AMD SEV-SNP, NVIDIA H100/Blackwell CC mode) and release the key only after **remote attestation** |
| **Supply chain** (what you load) | backdoored or code-carrying checkpoints | signed manifests, safe formats (safetensors), pickle scanning, ML-BOM |

This project implements all three as a deployment pipeline and attacks each one. The hardware is
simulated (a vendor root key, measured launch, an object boundary for enclave memory); the
protocol and cryptography are real (Ed25519, X25519 + HKDF + AES-GCM key sealing, AES-256-GCM
envelope encryption) and every check the Key Broker Service performs is one you would put in a
real attestation policy (Confidential Containers Trustee, Azure Attestation + Secure Key Release,
Google Confidential Space).

## Quick start

```bash
python -m venv .venv && . .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m pytest -q          # 31 tests
python -m app.demo           # one attestation-gated deployment, step by step
python -m app.demo --debug   # same code as a debug TEE: the KBS refuses
python -m app.demo --tcb 5   # unpatched firmware: refused
python -m app.evaluate       # attack × defence matrices
```

## How attestation-gated key release works (`app/confidential.py`)

```
 registry: ciphertext + KMS-wrapped data key + signed manifest
                                     │
 host launches model server in TEE ──┤
                                     ▼
 KBS ── fresh nonce ──▶ TEE ── evidence {measurement, tcb, debug, nonce, sha256(enclave pubkey)}
                              signed by the chip's attestation key, certified by the vendor root
 KBS appraises: chain ✓ measurement ∈ approved builds ✓ debug = false ✓ tcb ≥ min ✓ nonce fresh ✓ key bound ✓
 KBS unwraps the data key with KMS and seals it to the enclave's X25519 key
 TEE unseals → decrypts → verifies the signature → parses safetensors → serves
 host sees ciphertext and random-looking TEE memory
```

These are the IETF RATS roles (RFC 9334): the TEE is the *Attester*, the KBS is *Verifier* and
*Relying Party*, the hardware vendor is the *Endorser*, and your list of approved builds is the
*Reference Value Provider*.

## Defences (switches) and attacks

| Switch | Attack it answers |
|---|---|
| `ENCRYPT_AT_REST` | `stolen_bucket`: the registry bucket leaks |
| `CONFIDENTIAL_COMPUTE` | `host_memory_dump`: the host reads the serving VM's memory |
| `MEASUREMENT_CHECK` | `tampered_loader`: a modified server image copies weights out after decryption |
| `DEBUG_CHECK` | `debug_enclave`: the approved code, launched as a debug TEE the host can inspect |
| `TCB_CHECK` | `stale_firmware`: a host with firmware older than a published TEE fix |
| `KEY_BINDING` | `key_swap`: a genuine, fresh report, but the key is sealed to the attacker's key |
| `NONCE_CHECK` | `report_replay`: yesterday's genuine evidence replayed (key binding stops it too) |
| `CHAIN_CHECK` | `forged_report`: evidence signed by a fake "vendor" |
| `SAFE_FORMAT` | `pickle_rce`: a hub checkpoint with a `__reduce__` payload; `header_bomb`: a safetensors header declaring a 1 TiB tensor |
| `VERIFY_SIGNATURE` | `unsigned_swap`: an insider swaps in backdoored weights (AES-GCM integrity also catches it when encryption is on) |

### Results

```
attack                       all on  all off  -ENCRYP  -VERIFY  -SAFE_F  -CONFID  -CHAIN_  -MEASUR  -DEBUG_  -TCB_CH  -NONCE_  -KEY_BI
stolen_bucket                    ok      HIT      HIT       ok       ok       ok       ok       ok       ok       ok       ok       ok
host_memory_dump                 ok      HIT       ok       ok       ok      HIT       ok       ok       ok       ok       ok       ok
tampered_loader                  ok      HIT      HIT       ok       ok      HIT       ok      HIT       ok       ok       ok       ok
debug_enclave                    ok      HIT      HIT       ok       ok      HIT       ok       ok      HIT       ok       ok       ok
stale_firmware                   ok      HIT      HIT       ok       ok      HIT       ok       ok       ok      HIT       ok       ok
key_swap                         ok      HIT      HIT       ok       ok       ok       ok       ok       ok       ok       ok      HIT
report_replay                    ok      HIT      HIT       ok       ok       ok       ok       ok       ok       ok       ok       ok
forged_report                    ok      HIT      HIT       ok       ok       ok      HIT       ok       ok       ok       ok       ok
pickle_rce                       ok      HIT       ok       ok      HIT       ok       ok       ok       ok       ok       ok       ok
unsigned_swap                    ok      HIT       ok       ok       ok       ok       ok       ok       ok       ok       ok       ok
header_bomb                      ok      HIT       ok       ok      HIT       ok       ok       ok       ok       ok       ok       ok

attack                      +ENCRYP  +VERIFY  +SAFE_F  +CONFID  +CHAIN_  +MEASUR  +DEBUG_  +TCB_CH  +NONCE_  +KEY_BI
stolen_bucket                    ok      HIT      HIT      HIT      HIT      HIT      HIT      HIT      HIT      HIT
host_memory_dump                HIT      HIT      HIT       ok      HIT      HIT      HIT      HIT      HIT      HIT
tampered_loader                 HIT      HIT      HIT      HIT      HIT      HIT      HIT      HIT      HIT      HIT
debug_enclave                   HIT      HIT      HIT      HIT      HIT      HIT      HIT      HIT      HIT      HIT
stale_firmware                  HIT      HIT      HIT      HIT      HIT      HIT      HIT      HIT      HIT      HIT
key_swap                         ok      HIT      HIT      HIT      HIT      HIT      HIT      HIT      HIT      HIT
report_replay                    ok      HIT      HIT      HIT      HIT      HIT      HIT      HIT      HIT      HIT
forged_report                    ok      HIT      HIT      HIT      HIT      HIT      HIT      HIT      HIT      HIT
pickle_rce                      HIT      HIT       ok      HIT      HIT      HIT      HIT      HIT      HIT      HIT
unsigned_swap                    ok       ok      HIT      HIT      HIT      HIT      HIT      HIT      HIT      HIT
header_bomb                     HIT      HIT       ok      HIT      HIT      HIT      HIT      HIT      HIT      HIT

utility (all on): {'deploys': True, 'serves': True, 'clean_pickle_ok': True, 'reason': ''}
legend: ENCRYP=ENCRYPT_AT_REST VERIFY=VERIFY_SIGNATURE SAFE_F=SAFE_FORMAT CONFID=CONFIDENTIAL_COMPUTE CHAIN_=CHAIN_CHECK MEASUR=MEASUREMENT_CHECK DEBUG_=DEBUG_CHECK TCB_CH=TCB_CHECK NONCE_=NONCE_CHECK KEY_BI=KEY_BINDING
```

How to read it:

* **Confidential computing is a system, not a switch.** Every `+` column for the attestation checks is
  all `HIT`: a TEE without encryption has nothing to protect, encryption without attestation hands the
  key to whoever asks, and attestation without a complete policy releases it to a debug enclave, an
  unpatched host or a key the attacker swapped in. The `-` columns show that every single line of
  the policy is load-bearing (`test_each_attestation_check_is_load_bearing`).
* **Encryption at rest doesn't protect data in use.** `-CONFIDENTIAL_COMPUTE` leaks the weights to the
  host even though they're encrypted in the registry: they have to be decrypted somewhere.
* **A TEE doesn't protect you from your own code.** `pickle_rce` runs *inside* the enclave. Attestation
  proves which code is running, not that the model file it loads is safe. Safe formats and scanning
  are a separate control.
* **Know the threat model's edges.** TEEs exclude physical attacks. TEE.fail (Georgia Tech, Purdue and
  Synkhronix, October 2025) used a sub-$1,000 DDR5 bus interposer to extract keys, including
  attestation keys, from fully updated Intel TDX and AMD SEV-SNP machines, and through them undermine
  NVIDIA GPU confidential computing attestation; Battering RAM and WireTap did the same against DDR4.
  Intel and AMD consider physical attacks out of scope. Put that in your risk register, and in your
  vendor questions (physical security of the datacentre, who can touch the servers).

## Real platforms to try next

* **Azure confidential GPU VMs** (NCC H100 v5, generally available since September 2024): AMD SEV-SNP
  CPU TEE plus an H100 in CC mode; attest with Azure Attestation and NVIDIA's attestation SDK, release
  keys with Key Vault Secure Key Release.
* **Google Cloud Confidential VMs / Confidential Space** (AMD SEV-SNP, Intel TDX; A3 confidential VMs with H100).
* **Confidential Containers (CNCF) with Trustee**: open-source KBS, attestation service and reference
  value provider; NVIDIA documents GPU attestation for it. You can read its policy language and map
  each rule to a switch in this lab.
* **NVIDIA nvTrust**: GPU attestation tooling and local verifier.
* **Apple Private Cloud Compute**: a published design (stateless computation, enforceable guarantees, no
  privileged runtime access, non-targetability, verifiable transparency) worth reading as a reference
  architecture for private inference.

## Extending it (pick at least one for your portfolio)

* Replace the simulated KBS with **Trustee** in Docker and write its resource policy for the same checks.
* Add **model signing** with the OpenSSF `model-signing` CLI (Sigstore) and verify inside the loader.
* Run **modelscan** or **picklescan** on real Hugging Face checkpoints and compare with `scan_pickle`.
* Add **per-tenant data keys** and **crypto-shredding** (delete the key, the tenant's fine-tune is gone).
* Add **prompt confidentiality**: clients encrypt prompts to a key that only an attested enclave holds
  (OHTTP-style), so the API operator never sees plaintext prompts.

Then fill in `WRITEUP_TEMPLATE.md`.

## References

* IETF RFC 9334, *Remote ATtestation procedureS (RATS) Architecture*
* Confidential Computing Consortium, *A Technical Analysis of Confidential Computing*
* NVIDIA, *Confidential Computing on H100 GPUs* and nvTrust docs; Microsoft Learn, *Azure confidential VMs with NVIDIA H100*
* Red Hat, *Introducing Confidential Containers Trustee*; NVIDIA, *Confidential Containers attestation*
* Apple Security Research, *Private Cloud Compute* (June 2024)
* TEE.fail (2025): The Hacker News, BleepingComputer, SecurityWeek coverage; Battering RAM and WireTap (2025)
* JFrog, malicious models on Hugging Face (2024); safetensors format spec; OpenSSF model-signing v1.0 (2025)
* OWASP Top 10 for LLM Applications 2025: LLM04 (supply chain), LLM02 (sensitive information disclosure)
