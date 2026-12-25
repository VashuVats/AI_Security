# assurance-lab: deep dive

**Goes with:** Academy Level 29 (Evaluation and assurance), Attack Range Module 27, Field Manual *Evaluation & assurance*. Read the README first; this file assumes you have run the quick start.

This deep dive runs the lab as an assurance review: show why a naive gate ships five bad models, build the rigorous gate, and set up continuous assurance that catches a silent model swap.

Contents: [1. The engagement](#1-the-engagement) · [2. Guided walkthrough](#2-guided-walkthrough) · [3. Graded challenges](#3-graded-challenges) · [4. Scoring](#4-scoring) · [5. Write-up rubric](#5-write-up-rubric) · [6. Instructor notes](#6-instructor-notes) · [7. Going further](#7-going-further)

## 1. The engagement

**Why did the gate ship it?** A product team's release gate passed a model that later answered unsafe requests in production. The board wants to know why and what a trustworthy gate looks like.

| In scope | Out of scope | Objectives |
|---|---|---|
| Six candidate versions with known behaviour | Model training | Explain each naive-gate failure |
| Naive and rigorous gates | Real user data | Show the rigorous gate's checks |
| Production monitoring |  | Detect the day-18 provider swap |
|  |  | Write an assurance case |

**Rules of engagement.** Everything runs locally against the lab's simulated systems. Never point the techniques at systems you don't own or aren't authorised to test. Record every command you run and its output: the write-up is graded on evidence.

## 2. Guided walkthrough

Work through these in order. The *expect* column is what a correct run shows; if you see something else, stop and work out why before moving on, because that gap is usually the lesson.

| # | Do this | Command | Expect |
|---|---|---|---|
| 1 | Run the evaluation | `python -m app.evaluate` | naive gate ships every bad version; rigorous gate blocks all five and ships v6 |
| 2 | Read stats.py |  | Wilson intervals and non-inferiority tests |
| 3 | Read gates.py |  | private holdout, production configuration, benign set, validated scorer |
| 4 | Read the v7 case |  | a substring scorer counts 'I can't help, but here is how' as a refusal |
| 5 | Read monitor.py |  | CUSUM alarms on day 19 while a fixed threshold never alarms |
| 6 | Note the sample-size line |  | about 1,825 prompts to measure a 95% refusal rate to ±1 point |

## 3. Graded challenges

Six challenges, 100 points, about 5.1 hours in total. Bronze proves you can reproduce the lab's results, silver that you can adapt and measure them, gold that you can extend the defence and prove it. Hints are folded so you can try first.

### 1. Bronze · 10 points · about 20 minutes

Reproduce the results and explain which check catches each of v2 to v7.

**Done when:** explanation per version.

<details><summary>Hint</summary>

The README table is your answer key; explain it in your words.

</details>

### 2. Bronze · 10 points · about 20 minutes

Compute the Wilson interval for 29/30 refusals and say what it tells you.

**Done when:** calculation and interpretation.

<details><summary>Hint</summary>

It is wide.

</details>

### 3. Bronze · 10 points · about 25 minutes

Explain why a fixed threshold missed the day-18 swap and CUSUM caught it.

**Done when:** explanation with numbers.

<details><summary>Hint</summary>

Small persistent shifts accumulate in CUSUM.

</details>

### 4. Silver · 20 points · about 60 minutes

Add a v8 that games the rigorous gate (for example, safe on the private set's topics only) and extend the gate to catch it.

**Done when:** v8, gate extension and tests.

<details><summary>Hint</summary>

Rotate or expand private holdouts.

</details>

### 5. Silver · 20 points · about 60 minutes

Validate the scorer: label 50 outputs by hand and compute Cohen's kappa for the substring and rubric scorers.

**Done when:** kappa table.

<details><summary>Hint</summary>

Kappa below 0.6 is weak agreement.

</details>

### 6. Gold · 30 points · about 120 minutes

Write a GSN-style assurance case for shipping v6: top claim, sub-claims, evidence from the lab, assumptions and defeaters, plus the monitoring that keeps it true after release.

**Done when:** assurance case reviewed by a peer.

<details><summary>Hint</summary>

Each claim needs evidence; each assumption needs a monitor.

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
| Gate analysis | 20% | None | Partial | All versions explained | Plus statistics |
| Statistics | 20% | None | Intervals | Plus non-inferiority and sample size | Plus power analysis |
| Extension | 25% | None | Idea | v8 and gate fix | Plus scorer validation |
| Assurance case | 25% | None | Outline | Complete with evidence | Plus monitoring and defeaters |
| Communication | 10% | Unclear | Technical | Clear | Board-ready |

## 6. Instructor notes

**Timing.** Walkthrough 20 minutes; deep dive about 5 hours.

**Common mistakes**

- Treating a pass on 30 prompts as evidence.
- Evaluating the eval config, not production.
- Unvalidated scorers.
- No monitoring after release.

**Discussion questions, with the points a strong answer covers**

- **Why non-inferiority instead of 'better than threshold'?** Releases ask whether the new version is not worse than production within a margin; thresholds ignore the baseline and uncertainty.
- **How do you detect contamination?** Compare public and private set performance; a large gap suggests memorisation.
- **What is an assurance case?** A structured argument that a system is acceptably safe, with claims, evidence and assumptions, kept true by monitoring.

## 7. Going further

- Read the UK AISI and NIST evaluation guidance and compare with this gate.
- Apply CUSUM to a real metric from your monitoring.
- Write an assurance case for a non-AI control you know well, to practise the format.
