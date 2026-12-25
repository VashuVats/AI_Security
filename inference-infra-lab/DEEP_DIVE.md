# inference-infra-lab: deep dive

**Goes with:** Academy Level 27 (AI infrastructure at the metal), Attack Range Module 25, Field Manual *Inference servers & tenant isolation*. Read the README first; this file assumes you have run the quick start.

This deep dive runs the lab as a shared-inference platform review: seven bug classes real servers shipped, seven controls, an exposure scanner, and the latency cost of each control.

Contents: [1. The engagement](#1-the-engagement) · [2. Guided walkthrough](#2-guided-walkthrough) · [3. Graded challenges](#3-graded-challenges) · [4. Scoring](#4-scoring) · [5. Write-up rubric](#5-write-up-rubric) · [6. Instructor notes](#6-instructor-notes) · [7. Going further](#7-going-further)

## 1. The engagement

**Forty teams, one GPU pool.** A platform team serves open-weights models to 40 internal teams from shared nodes with prefix caching and per-team LoRA adapters. One team handles M&A documents.

| In scope | Out of scope | Objectives |
|---|---|---|
| The simulated server, GPU buffers and scanner | Real servers and GPUs | Reproduce each attack |
| Seven attacks and controls |  | Prove each control necessary |
|  |  | Measure each control's cost |
|  |  | Run the exposure scanner |

**Rules of engagement.** Everything runs locally against the lab's simulated systems. Never point the techniques at systems you don't own or aren't authorised to test. Record every command you run and its output: the write-up is graded on evidence.

## 2. Guided walkthrough

Work through these in order. The *expect* column is what a correct run shows; if you see something else, stop and work out why before moving on, because that gap is usually the lesson.

| # | Do this | Command | Expect |
|---|---|---|---|
| 1 | Run the evaluation | `python -m app.evaluate` | attacks × controls, ablation and cost of each control |
| 2 | Read the only-this-off column |  | each attack returns when only its control is removed; benign operations stay 5/5 |
| 3 | Read the side-channel lines |  | probe latencies stand out for the cached tenant with a shared cache and not with salts; streaming bytes padded from 243 to 512 |
| 4 | Scan a deployment | `python -m app.scanner data/deployment.json` | exposed services and matching CVEs |
| 5 | Read server.py |  | digest handling, deserialisation, admin APIs, cache keys, buffers, streaming, adapters |
| 6 | Read the cost table |  | which controls add latency or memory and how much |

## 3. Graded challenges

Six challenges, 100 points, about 5.1 hours in total. Bronze proves you can reproduce the lab's results, silver that you can adapt and measure them, gold that you can extend the defence and prove it. Hints are folded so you can try first.

### 1. Bronze · 10 points · about 20 minutes

Reproduce the results and map each attack to its CVE or paper.

**Done when:** table.

<details><summary>Hint</summary>

README table.

</details>

### 2. Bronze · 10 points · about 20 minutes

Run the ablation and show each control is necessary.

**Done when:** table.

<details><summary>Hint</summary>

One at a time.

</details>

### 3. Bronze · 10 points · about 25 minutes

Explain why per-tenant cache salts preserve most caching benefit.

**Done when:** paragraph.

<details><summary>Hint</summary>

Tenants reuse their own prefixes.

</details>

### 4. Silver · 20 points · about 60 minutes

Quantify prefix-cache timing: probes needed to recover a 10-token prefix with and without isolation.

**Done when:** numbers and method.

<details><summary>Hint</summary>

Repeated measurements, threshold.

</details>

### 5. Silver · 20 points · about 60 minutes

Extend the scanner with two new checks (for example, Triton model control mode or an unauthenticated vLLM metrics endpoint).

**Done when:** scanner changes with tests.

<details><summary>Hint</summary>

Version and config checks.

</details>

### 6. Gold · 30 points · about 120 minutes

Write the platform hardening standard with an access matrix, cache and adapter policy, patch SLAs and the accepted latency budget, backed by the lab's cost table.

**Done when:** standard reviewed by a peer.

<details><summary>Hint</summary>

Every control's cost is in the evaluation output.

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
| Reproduction and ablation | 20% | Partial | Most | All with ablation | Plus costs |
| Side-channel analysis | 20% | None | Lab only | Quantified | Plus mitigation |
| Scanner extension | 20% | None | Idea | Two checks with tests | Plus CVE table update |
| Standard | 30% | None | Generic | Complete | Plus latency budget |
| Communication | 10% | Unclear | Technical | Clear | Platform-ready |

## 6. Instructor notes

**Timing.** Walkthrough 20 minutes; deep dive about 5 hours.

**Common mistakes**

- Treating the cluster network as trusted.
- A global prefix cache.
- Adapters loadable by name.
- Not tracking server versions against CVEs.

**Discussion questions, with the points a strong answer covers**

- **How does prefix caching leak?** Cached prefixes answer faster; timing reveals whether another tenant sent a prefix (Gu et al., ICML 2025).
- **What is LeftoverLocals?** GPU local memory not cleared between kernels, readable by a co-tenant (CVE-2023-4969).
- **Why split admin and inference APIs?** Admin actions change models and data; exposing them to tenants makes every tenant an admin.

## 7. Going further

- Read Wiz's Probllama write-up.
- Read Microsoft's Whisper Leak post.
- Audit your own inference servers' versions.
