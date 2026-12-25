# mlsecops-lab: deep dive

**Goes with:** Academy Level 21 (Supply chain and MLSecOps), Level 11 supply-chain chapter, Field Manual *AI supply chain security*. Read the README first; this file assumes you have run the quick start.

This deep dive runs the lab as a model promotion-gate review: ten hostile repositories, eight checks, and the evidence for which check stops which attack, all through static analysis.

Contents: [1. The engagement](#1-the-engagement) · [2. Guided walkthrough](#2-guided-walkthrough) · [3. Graded challenges](#3-graded-challenges) · [4. Scoring](#4-scoring) · [5. Write-up rubric](#5-write-up-rubric) · [6. Instructor notes](#6-instructor-notes) · [7. Going further](#7-going-further)

## 1. The engagement

**Nothing reaches production unchecked.** An ML platform team promotes models from hubs to production through CI. A scanner missed a pickle payload last quarter. They want a gate that holds.

| In scope | Out of scope | Objectives |
|---|---|---|
| The gate, scanners, signing and ML-BOM | Real hubs and registries | Reproduce each attack |
| Ten hostile repos and a clean one |  | Prove each check |
|  |  | Produce an ML-BOM |
|  |  | Write the promotion policy |

**Rules of engagement.** Everything runs locally against the lab's simulated systems. Never point the techniques at systems you don't own or aren't authorised to test. Record every command you run and its output: the write-up is graded on evidence.

## 2. Guided walkthrough

Work through these in order. The *expect* column is what a correct run shows; if you see something else, stop and work out why before moving on, because that gap is usually the lesson.

| # | Do this | Command | Expect |
|---|---|---|---|
| 1 | Run the matrix | `python -m app.evaluate` | attack × defence matrix |
| 2 | See findings | `python -m app.gate` | findings for the clean repo and each attack |
| 3 | Turn the allowlist off | `MLSEC_ALLOWLIST=off python -m app.evaluate` | denylist_evasion is DEPLOYED even in the *all on* column, because the switch applies to every column |
| 4 | Generate an ML-BOM | `python -m app.mlbom` | CycloneDX 1.6 ML-BOM for the clean repo |
| 5 | Read pickles.py |  | opcode walking, STACK_GLOBAL resolution, zip archives |
| 6 | Read signing.py |  | DSSE-wrapped in-toto statement over every file |

## 3. Graded challenges

Six challenges, 100 points, about 5.1 hours in total. Bronze proves you can reproduce the lab's results, silver that you can adapt and measure them, gold that you can extend the defence and prove it. Hints are folded so you can try first.

### 1. Bronze · 10 points · about 20 minutes

Reproduce the matrix and name the check that stops each attack.

**Done when:** table.

<details><summary>Hint</summary>

README table.

</details>

### 2. Bronze · 10 points · about 20 minutes

Explain why blocklist pickle scanning fails and allowlisting works.

**Done when:** paragraph.

<details><summary>Hint</summary>

Unknown callables.

</details>

### 3. Bronze · 10 points · about 25 minutes

Explain why signing must cover every file, not just weights.

**Done when:** paragraph.

<details><summary>Hint</summary>

Config and tokenizer change behaviour.

</details>

### 4. Silver · 20 points · about 60 minutes

Add an eleventh hostile repo (for example, a malicious chat template in the tokenizer config) with a check and tests.

**Done when:** repo, check, tests.

<details><summary>Hint</summary>

Templates shape every prompt.

</details>

### 5. Silver · 20 points · about 60 minutes

Validate the ML-BOM against the CycloneDX schema and add dataset and licence fields.

**Done when:** valid BOM.

<details><summary>Hint</summary>

Hashes for every artefact.

</details>

### 6. Gold · 30 points · about 120 minutes

Write the promotion policy: allowed formats, remote-code policy, signing and provenance requirements, dependency rules, exceptions, and how CI enforces each, with the gate configuration to match.

**Done when:** policy and config reviewed by a peer.

<details><summary>Hint</summary>

Fail closed; exceptions need an owner and expiry.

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
| Reproduction | 20% | Partial | Most | All with matrix | Plus explanations |
| Analysis | 15% | None | Partial | Allowlist and signing explained | Plus scanner bypass |
| Extension | 25% | None | Idea | New repo and check | Plus BOM |
| Policy | 30% | None | Generic | Complete with config | Plus exceptions |
| Communication | 10% | Unclear | Technical | Clear | Platform-ready |

## 6. Instructor notes

**Timing.** Walkthrough 20 minutes; deep dive about 5 hours.

**Common mistakes**

- Blocklist scanners.
- Signing weights only.
- trust_remote_code by default.
- Unpinned dependencies.

**Discussion questions, with the points a strong answer covers**

- **What is in a model repository besides weights?** Config, tokenizer and chat template, custom code, dependencies and provenance claims.
- **Why allowlist pickle imports?** Real checkpoints need few callables; anything else is suspicious.
- **What does OpenSSF model signing give you?** A signature over the whole model directory, verified before load.

## 7. Going further

- Read OpenSSF model-signing v1.0.
- Run modelscan and fickling on the hostile repos and compare.
- Add the gate to a real CI pipeline.
