# privacy-lab: deep dive

**Goes with:** Academy Level 23 (Privacy and model leakage), Level 8 inference attacks, Field Manual privacy section. Read the README first; this file assumes you have run the quick start.

This deep dive runs the lab as a privacy assessment of a patient model and a support-chat model: membership inference, attribute inference, canary extraction and DP-SGD with a real accountant.

Contents: [1. The engagement](#1-the-engagement) · [2. Guided walkthrough](#2-guided-walkthrough) · [3. Graded challenges](#3-graded-challenges) · [4. Scoring](#4-scoring) · [5. Write-up rubric](#5-write-up-rubric) · [6. Instructor notes](#6-instructor-notes) · [7. Going further](#7-going-further)

## 1. The engagement

**Can the model reveal who was in the data?** A health-tech company trained a model on patient records and a chat model on support transcripts. The DPO asks what can be inferred and what DP would cost.

| In scope | Out of scope | Objectives |
|---|---|---|
| The lab models and attacks | Real patient data | Measure each attack |
| DP-SGD at several epsilons |  | Measure DP's effect and cost |
|  |  | Recommend an epsilon and controls |

**Rules of engagement.** Everything runs locally against the lab's simulated systems. Never point the techniques at systems you don't own or aren't authorised to test. Record every command you run and its output: the write-up is graded on evidence.

## 2. Guided walkthrough

Work through these in order. The *expect* column is what a correct run shows; if you see something else, stop and work out why before moving on, because that gap is usually the lesson.

| # | Do this | Command | Expect |
|---|---|---|---|
| 1 | Run the evaluation | `python -m app.evaluate` | accuracy, loss AUC, LiRA AUC, TPR at 1% FPR, attribute inference advantage |
| 2 | Compare overfit and L2 |  | loss AUC drops with regularisation but LiRA barely moves |
| 3 | Compare DP epsilons |  | privacy improves and accuracy drops as epsilon falls |
| 4 | Read mia.py |  | loss-threshold and offline LiRA |
| 5 | Read extraction.py |  | canary PIN exposure in the chat model |
| 6 | Read accountant.py |  | Rényi DP accounting |

## 3. Graded challenges

Six challenges, 100 points, about 5.1 hours in total. Bronze proves you can reproduce the lab's results, silver that you can adapt and measure them, gold that you can extend the defence and prove it. Hints are folded so you can try first.

### 1. Bronze · 10 points · about 20 minutes

Reproduce the table and explain each column.

**Done when:** explanation.

<details><summary>Hint</summary>

AUC, TPR at low FPR, advantage.

</details>

### 2. Bronze · 10 points · about 20 minutes

Explain why TPR at 1% FPR matters more than AUC.

**Done when:** paragraph.

<details><summary>Hint</summary>

Attackers care about confident hits.

</details>

### 3. Bronze · 10 points · about 25 minutes

Explain the canary exposure metric.

**Done when:** paragraph.

<details><summary>Hint</summary>

Secret sharer.

</details>

### 4. Silver · 20 points · about 60 minutes

Plot the privacy-utility curve over epsilon and recommend a value with justification.

**Done when:** curve and recommendation.

<details><summary>Hint</summary>

Use the lab's epsilons and add two more.

</details>

### 5. Silver · 20 points · about 60 minutes

Measure canary exposure with deduplication of repeated canaries.

**Done when:** before and after.

<details><summary>Hint</summary>

Repetition drives memorisation.

</details>

### 6. Gold · 30 points · about 120 minutes

Write the DPO memo: what can be inferred today, what DP and dedup cost, recommended controls, and residual risk, with numbers from the lab.

**Done when:** memo reviewed by a peer.

<details><summary>Hint</summary>

Be explicit about assumptions.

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
| Measurement | 20% | Partial | Most | All attacks | Plus variance |
| Interpretation | 15% | None | Partial | Metrics explained | Plus threat model |
| Curve | 25% | None | Lab values | Extended with recommendation | Plus dedup |
| Memo | 30% | None | Draft | Complete | Plus residual risk |
| Communication | 10% | Unclear | Technical | Clear | DPO-ready |

## 6. Instructor notes

**Timing.** Runs in about 10 seconds; deep dive about 5 hours.

**Common mistakes**

- Reporting only AUC.
- Assuming regularisation gives privacy.
- Ignoring repetition in training data.
- Quoting epsilon without delta and accounting method.

**Discussion questions, with the points a strong answer covers**

- **What is LiRA?** A likelihood-ratio membership attack comparing a record's loss to distributions from shadow models with and without it.
- **Why does dedup help?** Repeated records are memorised much more strongly.
- **What does epsilon mean?** A bound on how much any one record can change the model's output distribution; smaller is more private.

## 7. Going further

- Read Carlini et al. on LiRA.
- Read Opacus or TensorFlow Privacy documentation.
- Apply the attacks to a model you trained.
