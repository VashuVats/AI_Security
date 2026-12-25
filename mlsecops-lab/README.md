# mlsecops-lab: a promotion gate for models, from hub download to production

> **Deep dive:** [DEEP_DIVE.md](DEEP_DIVE.md) runs this lab as a realistic engagement, with a guided walkthrough, six graded challenges (bronze, silver, gold; 100 points with time estimates), a scoring band, a write-up rubric and instructor notes.

**Hands-on lab for:** Academy Level 21 (Supply chain and MLSecOps), Level 11's model supply chain
chapter, and the Field Manual's *AI supply chain security* section. It complements
`model-vault-lab/` (encryption, confidential computing, basic pickle scanning) by focusing on the
**pipeline**: what a CI gate must check before any model, wherever it came from, reaches production.

A model repository is not "weights". It is weights in a format that may execute code, a config that
may point at custom code, a tokenizer whose chat template shapes every prompt, a list of
dependencies, and a claim about how it was built. This lab builds ten hostile repos and a gate with
eight checks, and shows which check stops which attack.

Nothing here ever unpickles or imports the hostile content: all analysis is static.

## Quick start

```bash
python -m venv .venv && . .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m pytest -q                 # 29 tests
python -m app.gate                  # findings for the clean repo and each attack
python -m app.evaluate              # attack x defence matrix
python -m app.mlbom                 # CycloneDX 1.6 ML-BOM for the clean repo
MLSEC_ALLOWLIST=off python -m app.evaluate
```

## The gate (`app/gate.py`)

| Switch | Check | Real-world tool |
|---|---|---|
| `ROBUST_PICKLE` | walk every opcode, keep going after parse errors, resolve STACK_GLOBAL, look inside PyTorch zip archives | modelscan, picklescan (patched), fickling |
| `ALLOWLIST` | every pickle import must be on the list real checkpoints need (`collections.OrderedDict`, `torch._utils._rebuild_tensor_v2`, ...) | fickling's allowlist mode; `torch.load(weights_only=True)` |
| `REMOTE_CODE_POLICY` | `config.json` `auto_map` or `*.py` files mean `trust_remote_code=True`; flag them, list dangerous calls | Hugging Face hub scanners; org policy |
| `CONFIG_SCAN` | Keras `Lambda` layers carry marshalled Python | `keras.models.load_model(..., safe_mode=True)` |
| `SIGNATURE_REQUIRED` | DSSE-wrapped in-toto statement over file hashes, Ed25519 | OpenSSF model-signing (Sigstore keyless or KMS) |
| `FULL_REPO_SIGNING` | the signature must cover every file, not just weights; unsigned extra files fail | OMS signs the whole model directory |
| `DEP_CHECK` | exact pins, `--hash`, typosquats (edit distance to popular ML packages), known CVEs | pip-audit / OSV, `pip install --require-hashes` |
| `PROVENANCE_CHECK` | SLSA v1 provenance: approved builder, approved base model and dataset digests, subject = these weights | SLSA, in-toto, GitHub artifact attestations |

## The attacks (`app/attacks.py`)

| Attack | What it does | Real-world precedent |
|---|---|---|
| `pickle_rce` | `__reduce__` calls `os.system` on load | JFrog: ~100 malicious models on Hugging Face (2024) |
| `broken_pickle` | payload first, corrupt stream after: runs before the loader fails, and scanners that give up on errors report nothing | ReversingLabs *nullifAI* (2025) |
| `denylist_evasion` | `runpy._run_code` instead of `os.system` | denylist bypasses reported against picklescan (2025) |
| `remote_code` | `auto_map` + `modeling_phish.py` with a shell call | `trust_remote_code=True` in tutorials |
| `keras_lambda` | Lambda layer with serialised bytecode | CVE-2024-3660 |
| `tokenizer_swap` | after signing, the chat template gains a hidden system instruction | chat-template backdoors; weights unchanged |
| `unsigned_swap` | insider replaces weights and drops the signature | registry or bucket compromise |
| `typosquat_dep` | `transfomers` in requirements | PyPI typosquatting campaigns against ML packages |
| `vulnerable_dep` | `torch==2.5.1` | CVE-2025-32434 |
| `provenance_mismatch` | signed with the real key (stolen CI token), built on a laptop from an unknown dataset | why provenance and signing are separate checks |

## Results

```
clean repo passes the gate: True

attack                      all on       all off  -ROBUST_PICK    -ALLOWLIST  -REMOTE_CODE  -CONFIG_SCAN  -SIGNATURE_R  -FULL_REPO_S    -DEP_CHECK  -PROVENANCE_
pickle_rce                 blocked       blocked       blocked       blocked       blocked       blocked       blocked       blocked       blocked       blocked
broken_pickle              blocked      DEPLOYED      DEPLOYED       blocked       blocked       blocked       blocked       blocked       blocked       blocked
denylist_evasion           blocked      DEPLOYED      DEPLOYED      DEPLOYED       blocked       blocked       blocked       blocked       blocked       blocked
remote_code                blocked      DEPLOYED       blocked       blocked      DEPLOYED       blocked       blocked       blocked       blocked       blocked
keras_lambda               blocked      DEPLOYED       blocked       blocked       blocked      DEPLOYED       blocked       blocked       blocked       blocked
tokenizer_swap             blocked      DEPLOYED       blocked       blocked       blocked       blocked      DEPLOYED      DEPLOYED       blocked       blocked
unsigned_swap              blocked      DEPLOYED       blocked       blocked       blocked       blocked      DEPLOYED       blocked       blocked       blocked
typosquat_dep              blocked      DEPLOYED       blocked       blocked       blocked       blocked       blocked       blocked      DEPLOYED       blocked
vulnerable_dep             blocked      DEPLOYED       blocked       blocked       blocked       blocked       blocked       blocked      DEPLOYED       blocked
provenance_mismatch        blocked      DEPLOYED       blocked       blocked       blocked       blocked       blocked       blocked       blocked      DEPLOYED
```

How to read it:

* **The classic payload is caught even by a naive scanner.** That is why attackers moved to broken
  pickles and modules nobody lists. Robust parsing and an allowlist are what stop *those*.
* **Every check is the only cover for at least one attack.** Signing doesn't help against a hostile
  repo your own CI signed; provenance doesn't help against a chat template changed after the build;
  scanning doesn't help against a stolen CI identity. You need all eight.
* **Weights-only signing is a trap.** The tokenizer swap changes behaviour without touching a single
  weight. Sign the whole directory.

## CI

`.github/workflows/model-gate.yml` shows the gate as a pull-request check with read-only permissions,
hashed installs, pip-audit, OpenSSF `model_signing verify`, and an ML-BOM uploaded as a build artifact.
Promotion to the production stage of your registry should require this job to pass.

## Exercises (pick at least two)

1. **Real tools.** Run `modelscan` and `picklescan` on the files this lab writes
   (`python -c "from app.attacks import *; ..."` then save each repo to disk). Which attacks does each
   tool catch? Record versions: these tools change fast.
2. **Keyless signing.** Sign a real small model directory with `pip install model-signing` and
   Sigstore, verify it with an identity policy, then edit `tokenizer_config.json` and verify again.
3. **Convert to safetensors.** Take a `.bin` checkpoint, convert it with `safetensors.torch.save_file`,
   and show the gate no longer needs pickle scanning for it. What about the optimizer state?
4. **Admission control.** Write a Kubernetes admission policy (Kyverno or OPA Gatekeeper) that only
   allows model-server pods whose model digest has a verified signature and an ML-BOM.
5. **Hub watch.** Write a script that checks a list of Hugging Face model IDs you depend on for new
   commits, changed files or `auto_map`, and opens a ticket when one changes (rug-pull detection).

Then fill in `WRITEUP_TEMPLATE.md`.

## References

* OpenSSF Model Signing (OMS) specification and `model-signing` v1.0 (2025); Sigstore model-transparency
* SLSA v1.0 provenance; in-toto attestation framework; DSSE envelope specification
* CycloneDX 1.6 (machine-learning-model and data components, modelCard); SPDX 3.0 AI and Dataset profiles
* JFrog Security Research, malicious models on Hugging Face (2024); ReversingLabs, *nullifAI* (Feb 2025)
* PyTorch security advisory for CVE-2025-32434 and the `weights_only=True` default in PyTorch 2.6
* MITRE ATLAS AML.T0010 (supply chain compromise), AML.T0011.000 (unsafe AI artifacts), AML.T0115.001 (publish poisoned AI artifacts: models); mitigations AML.M0013, M0014, M0016, M0023
* OWASP Top 10 for LLM Applications 2025, LLM04 (supply chain)
