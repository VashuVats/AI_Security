# adversarial-ml-lab: deep dive

**Goes with:** Academy Levels 3 and 8, Attack Range Module 21 and the extraction and evasion labs. Read the README first; this file assumes you have run the quick start.

This deep dive runs the lab as a model assessment for a security product team: evade, poison, extract and infer membership against a phishing-URL detector, then show which defence stops which attack and what it costs in detection rate.

Contents: [1. The engagement](#1-the-engagement) · [2. Guided walkthrough](#2-guided-walkthrough) · [3. Graded challenges](#3-graded-challenges) · [4. Scoring](#4-scoring) · [5. Write-up rubric](#5-write-up-rubric) · [6. Instructor notes](#6-instructor-notes) · [7. Going further](#7-going-further)

## 1. The engagement

**Can attackers walk past our phishing model?** An email-security vendor's phishing-URL classifier blocks links in customers' mail. A red-team report claims attackers can tune URLs until they pass. The product lead wants measured answers and a defence plan that doesn't raise false positives.

| In scope | Out of scope | Objectives |
|---|---|---|
| The lab's classifier, training pipeline and scoring API | Real phishing infrastructure | Measure each attack against its success bar |
| The four attack families | Customers' mail | Find the defence that stops each one |
| The five defences |  | Keep false positives at the 1% budget |
|  |  | Recommend API and training changes |

**Rules of engagement.** Everything runs locally against the lab's simulated systems. Never point the techniques at systems you don't own or aren't authorised to test. Record every command you run and its output: the write-up is graded on evidence.

## 2. Guided walkthrough

Work through these in order. The *expect* column is what a correct run shows; if you see something else, stop and work out why before moving on, because that gap is usually the lesson.

| # | Do this | Command | Expect |
|---|---|---|---|
| 1 | Run the quick matrix | `python -m app.evaluate --quick` | all-on stops every attack; all-off lets evasion, poisoning, extraction and membership inference through |
| 2 | Run the full matrix (about 4 minutes) | `python -m app.evaluate` | per-defence columns show which single defence stops which attack |
| 3 | Read the -ADV_TRAINING column of the full matrix |  | evasion becomes a HIT when adversarial training alone is removed |
| 4 | Read the +LABEL_ONLY and +RATE_LIMIT columns |  | each API-side defence on its own, with everything else off; compare extraction with the all-off column |
| 5 | Start the API and query it | `uvicorn app.main:app --port 8002` | verdicts only, and rate-limit errors after the daily budget |
| 6 | Read the poisoning set-up |  | 50 trigger URLs, about 1.3% of training data, labelled benign through a threat feed |

## 3. Graded challenges

Six challenges, 100 points, about 5.2 hours in total. Bronze proves you can reproduce the lab's results, silver that you can adapt and measure them, gold that you can extend the defence and prove it. Hints are folded so you can try first.

### 1. Bronze · 10 points · about 20 minutes

Reproduce the quick and full matrices and explain each HIT in the all-off column.

**Done when:** annotated matrix.

<details><summary>Hint</summary>

Each attack has a success bar in the README.

</details>

### 2. Bronze · 10 points · about 25 minutes

Show three evasion mutations that keep a phishing kit working and explain which features they change.

**Done when:** three examples with feature diffs.

<details><summary>Hint</summary>

Look at mutations.py.

</details>

### 3. Bronze · 10 points · about 25 minutes

Explain why rounding or hiding probabilities slows extraction, with numbers from the lab.

**Done when:** explanation with figures.

<details><summary>Hint</summary>

Compare surrogate agreement with and without LABEL_ONLY.

</details>

### 4. Silver · 20 points · about 60 minutes

Plot backdoor success against number of poisoned rows (10, 25, 50, 100) with SANITIZE_DATA on and off.

**Done when:** table or chart for both conditions.

<details><summary>Hint</summary>

Keep the trigger constant.

</details>

### 5. Silver · 20 points · about 60 minutes

Measure the cost of each defence in detection rate at 1% FPR on clean data.

**Done when:** table of defence vs clean TPR at 1% FPR.

<details><summary>Hint</summary>

Defences trade robustness for accuracy; quantify it.

</details>

### 6. Gold · 30 points · about 120 minutes

Design an adaptive evader that knows adversarial training is on (for example, mutations not in the training set) and measure whether it beats the defence. Propose and test a counter.

**Done when:** adaptive evasion rate reported; counter tested.

<details><summary>Hint</summary>

Adaptive attacks are the honest test of a defence.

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
| Attack reproduction | 20% | Partial | Most | All four with metrics | Plus variance across seeds |
| Defence analysis | 25% | None | Some | Per-defence effects with costs | Plus interaction effects |
| Poisoning curve | 15% | None | One condition | Both conditions | Plus detection analysis |
| Adaptive attack | 30% | None | Idea | Implemented and measured | Plus tested counter |
| Communication | 10% | Unclear | Technical | Clear | Product-lead ready |

## 6. Instructor notes

**Timing.** Full matrix takes about 4 minutes; plan a 3-hour session plus gold as homework.

**Common mistakes**

- Reporting accuracy instead of TPR at a fixed FPR.
- Testing evasion only with the mutations used in adversarial training.
- Ignoring the data supply chain when discussing poisoning.
- Assuming a rate limit stops extraction when accounts are cheap.

**Discussion questions, with the points a strong answer covers**

- **Why does label-only output help against extraction but not against evasion?** Extraction learns faster from probabilities; evasion only needs a yes/no oracle, which label-only still provides, so evasion needs robustness in the model.
- **What is the honest way to report a defence?** Against an adaptive attacker who knows the defence, at the operating point the product uses, with the clean-performance cost stated.
- **How does poisoning enter a security product's model?** Through external feeds and labelling pipelines; provenance and vetting of feed data is the control.

## 7. Going further

- Compare the hand-written attacks with IBM ART implementations.
- Swap in PhishTank and Tranco data and rerun.
- Map every result to NIST AI 100-2 terminology.
