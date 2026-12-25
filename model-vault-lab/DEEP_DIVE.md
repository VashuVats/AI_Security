# model-vault-lab: deep dive

**Goes with:** Academy Level 11 (supply chain and confidential computing), Attack Range Module 18 (lab 18.10), Field Manual *Confidential computing for AI*. Read the README first; this file assumes you have run the quick start.

This deep dive runs the lab as a weights-protection review: envelope encryption at rest, attestation-gated key release in use, and signed safe formats in the supply chain, with attacks on each check.

Contents: [1. The engagement](#1-the-engagement) · [2. Guided walkthrough](#2-guided-walkthrough) · [3. Graded challenges](#3-graded-challenges) · [4. Scoring](#4-scoring) · [5. Write-up rubric](#5-write-up-rubric) · [6. Instructor notes](#6-instructor-notes) · [7. Going further](#7-going-further)

## 1. The engagement

**Protect the weights.** A company licenses a proprietary model to run in a cloud tenant it doesn't control. It wants proof that the cloud operator and a compromised host can't steal the weights.

| In scope | Out of scope | Objectives |
|---|---|---|
| The deployment pipeline, KBS and simulated TEE | Real hardware attestation services | Reproduce each attack |
| Attacks on each check |  | Prove each KBS check |
|  |  | Write the attestation policy |

**Rules of engagement.** Everything runs locally against the lab's simulated systems. Never point the techniques at systems you don't own or aren't authorised to test. Record every command you run and its output: the write-up is graded on evidence.

## 2. Guided walkthrough

Work through these in order. The *expect* column is what a correct run shows; if you see something else, stop and work out why before moving on, because that gap is usually the lesson.

| # | Do this | Command | Expect |
|---|---|---|---|
| 1 | Run a deployment | `python -m app.demo` | one attestation-gated deployment step by step |
| 2 | Try a debug TEE | `python -m app.demo --debug` | the KBS refuses |
| 3 | Try old firmware | `python -m app.demo --tcb 5` | refused for an unpatched TCB |
| 4 | Run the matrix | `python -m app.evaluate` | attack × defence matrices |
| 5 | Read confidential.py |  | measurement, nonce, TCB, debug and key-binding checks |
| 6 | Read artifacts.py |  | AES-256-GCM envelope encryption with wrapped data keys |

## 3. Graded challenges

Six challenges, 100 points, about 5.1 hours in total. Bronze proves you can reproduce the lab's results, silver that you can adapt and measure them, gold that you can extend the defence and prove it. Hints are folded so you can try first.

### 1. Bronze · 10 points · about 20 minutes

Reproduce the matrix and explain each KBS check.

**Done when:** table.

<details><summary>Hint</summary>

Measurement, nonce, TCB, debug, chain, key binding.

</details>

### 2. Bronze · 10 points · about 20 minutes

Explain what happens without nonce checking.

**Done when:** paragraph.

<details><summary>Hint</summary>

Replay of an old attestation.

</details>

### 3. Bronze · 10 points · about 25 minutes

Explain what attestation does not protect against (for example, TEE.fail-style physical attacks).

**Done when:** paragraph.

<details><summary>Hint</summary>

Know the limits.

</details>

### 4. Silver · 20 points · about 60 minutes

Add an attack where a correct measurement is presented from a different machine and show which check stops it.

**Done when:** attack and result.

<details><summary>Hint</summary>

Key binding to the attested public key.

</details>

### 5. Silver · 20 points · about 60 minutes

Write the attestation policy in a format like Confidential Containers Trustee and map each rule to a lab check.

**Done when:** policy with mapping.

<details><summary>Hint</summary>

Reference values and TCB minimums.

</details>

### 6. Gold · 30 points · about 120 minutes

Write the weights-protection design for a real cloud deployment: KMS hierarchy, attestation service, policy, rotation, monitoring and incident response for a failed attestation.

**Done when:** design reviewed by a peer.

<details><summary>Hint</summary>

Include who holds which key.

</details>

## 4. Scoring

| Component | Weight | How it is scored |
|---|---|---|
| Challenges | 60% | points earned ÷ 100 |
| Write-up | 40% | rubric below: each row's level 1 to 4 maps to 0, ⅓, ⅔ or all of its weight |

| Band | Score | Meaning |
|---|---|---|
| A | ≥ 90 | Distinction: you could run this engagement for a client |
| B | 80 to 89 | Strong: minor gaps in evidence or extension |
| C | 70 to 79 | Competent: attempt the gold challenge again |
| D | 60 to 69 | Developing: redo the walkthrough and silver tier |
| F | < 60 | Not yet: start again from the README and the Academy level |

## 5. Write-up rubric

Use `WRITEUP_TEMPLATE.md` if the lab has one. Rate yourself, then ask a peer to rate you blind and compare.

| Criterion | Weight | 1 · Beginning | 2 · Developing | 3 · Proficient | 4 · Exemplary |
|---|---|---|---|---|---|
| Reproduction | 20% | Partial | Most | All checks explained | Plus demo variants |
| Limits | 15% | None | Partial | Clear limits | Plus threat model |
| Extension | 25% | None | Idea | New attack and check | Plus policy |
| Design | 30% | None | Sketch | Complete | Plus IR |
| Communication | 10% | Unclear | Technical | Clear | Customer-ready |

## 6. Instructor notes

**Timing.** Walkthrough 20 minutes; deep dive about 5 hours.

**Common mistakes**

- Encrypting at rest but decrypting outside a TEE.
- Allowing debug TEEs.
- No TCB minimums.
- Not binding keys to the attested identity.

**Discussion questions, with the points a strong answer covers**

- **What is attestation-gated key release?** The KBS releases a model key only after verifying evidence that expected code runs in a genuine, patched TEE.
- **Why check TCB versions?** Old firmware has known vulnerabilities that break TEE guarantees.
- **What protects weights in the supply chain?** Signed manifests, safe formats and scanning.

## 7. Going further

- Read the RATS architecture (RFC 9334).
- Read NVIDIA's confidential computing documentation.
- Read TEE.fail and similar papers on limits.
