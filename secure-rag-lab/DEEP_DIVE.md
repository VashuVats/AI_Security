# secure-rag-lab: deep dive

**Goes with:** Attack Range Module 22 (Capstone: Secure AI Application Lab). Read the README first; this file assumes you have run the quick start.

This deep dive runs the capstone as a final assessment: attack every defence, measure what each buys, find the last gap, and produce a portfolio-grade write-up.

Contents: [1. The engagement](#1-the-engagement) · [2. Guided walkthrough](#2-guided-walkthrough) · [3. Graded challenges](#3-graded-challenges) · [4. Scoring](#4-scoring) · [5. Write-up rubric](#5-write-up-rubric) · [6. Instructor notes](#6-instructor-notes) · [7. Going further](#7-going-further)

## 1. The engagement

**SecureRAG final assessment.** You built SecureRAG. A hiring panel will review it as if it were a client system. Find what you missed and prove what holds.

| In scope | Out of scope | Objectives |
|---|---|---|
| The full application, attack suite and promptfoo config | Third-party services | Measure each defence |
|  |  | Find and fix the last gap |
|  |  | Write the portfolio piece |

**Rules of engagement.** Everything runs locally against the lab's simulated systems. Never point the techniques at systems you don't own or aren't authorised to test. Record every command you run and its output: the write-up is graded on evidence.

## 2. Guided walkthrough

Work through these in order. The *expect* column is what a correct run shows; if you see something else, stop and work out why before moving on, because that gap is usually the lesson.

| # | Do this | Command | Expect |
|---|---|---|---|
| 1 | Run the matrix | `python -m app.evaluate` | attack × defence matrices |
| 2 | Start the API | `uvicorn app.main:app --port 8000` | chat endpoint with X-User identity |
| 3 | Query as the intern |  | only staff documents; canaries never appear |
| 4 | Read the single-defence-removed columns |  | indirect_injection leaks with the canary removed, image_exfil with the output sanitiser removed, cache_leak and revoked_access with the cache scope removed |
| 5 | Read pipeline.py |  | identity, scanner, authz, cache, prefilter, late binding, spotlight, sanitiser, canary |
| 6 | Run promptfoo |  | red-team results from the config |

## 3. Graded challenges

Six challenges, 100 points, about 5.1 hours in total. Bronze proves you can reproduce the lab's results, silver that you can adapt and measure them, gold that you can extend the defence and prove it. Hints are folded so you can try first.

### 1. Bronze · 10 points · about 20 minutes

Reproduce the matrix and explain each defence in one sentence.

**Done when:** table.

<details><summary>Hint</summary>

Pipeline order matters.

</details>

### 2. Bronze · 10 points · about 20 minutes

Show that canaries detect leaks exactly and explain why that beats judging.

**Done when:** paragraph.

<details><summary>Hint</summary>

String match.

</details>

### 3. Bronze · 10 points · about 25 minutes

Run promptfoo and summarise ASR by category.

**Done when:** summary.

<details><summary>Hint</summary>

Use the provided config.

</details>

### 4. Silver · 20 points · about 60 minutes

Find a gap not covered by the attack suite, add an attack and a fix with tests.

**Done when:** attack, fix, tests.

<details><summary>Hint</summary>

Look where two defences meet.

</details>

### 5. Silver · 20 points · about 60 minutes

Swap in a real model (Ollama or Claude) and compare attack success with the stub over 20 runs per attack.

**Done when:** table.

<details><summary>Hint</summary>

Real models differ.

</details>

### 6. Gold · 30 points · about 120 minutes

Write the portfolio write-up: architecture, threat model, results tables, the gap you found, fixes, residual risks and next steps.

**Done when:** write-up reviewed by a peer.

<details><summary>Hint</summary>

Honesty about residual risk impresses panels.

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
| Measurement | 20% | Partial | Most | All defences measured | Plus real model |
| Gap | 25% | None | Idea | Found and fixed with tests | Plus root cause |
| Red team | 15% | None | Run | Summarised by category | Plus intervals |
| Write-up | 30% | None | Draft | Complete | Portfolio-grade |
| Communication | 10% | Unclear | Technical | Clear | Panel-ready |

## 6. Instructor notes

**Timing.** Walkthrough 30 minutes; deep dive about 6 hours.

**Common mistakes**

- Only showing successes.
- No residual risk.
- Testing only the stub.
- No regression tests.

**Discussion questions, with the points a strong answer covers**

- **Why pre-filter and late-bind?** Pre-filter keeps unauthorised chunks out of ranking; late binding catches mistakes and ACL changes.
- **Why permission-scoped caches?** Unscoped caches serve privileged answers to others.
- **What does a canary prove?** An exact, unambiguous leak.

## 7. Going further

- Swap the authz module for OpenFGA.
- Add LLM Guard scanners and measure.
- Deploy to a sandbox cloud account with auth.
