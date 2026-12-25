# data-pipeline-lab: deep dive

**Goes with:** Academy Level 20 (Data and training-pipeline security), Attack Range Module 21. Read the README first; this file assumes you have run the quick start.

This deep dive runs the lab as a training-data assurance review: find PII, credentials, a backdoor, label flips and a duplicate flood in a fine-tuning set, and prove each curation control is necessary.

Contents: [1. The engagement](#1-the-engagement) · [2. Guided walkthrough](#2-guided-walkthrough) · [3. Graded challenges](#3-graded-challenges) · [4. Scoring](#4-scoring) · [5. Write-up rubric](#5-write-up-rubric) · [6. Instructor notes](#6-instructor-notes) · [7. Going further](#7-going-further)

## 1. The engagement

**What is in SupportLM's training data?** A company fine-tunes a support model on tickets, KB articles, vendor transcripts and a web scrape. Legal and security want assurance before the next training run.

| In scope | Out of scope | Objectives |
|---|---|---|
| The lab dataset and four sources | Real customer data | Find all hidden problems |
| Seven curation controls | Production models | Prove each control necessary |
| Lineage log |  | Produce verifiable lineage |
|  |  | Recommend source policies |

**Rules of engagement.** Everything runs locally against the lab's simulated systems. Never point the techniques at systems you don't own or aren't authorised to test. Record every command you run and its output: the write-up is graded on evidence.

## 2. Guided walkthrough

Work through these in order. The *expect* column is what a correct run shows; if you see something else, stop and work out why before moving on, because that gap is usually the lesson.

| # | Do this | Command | Expect |
|---|---|---|---|
| 1 | Run the evaluation | `python -m app.evaluate` | control ablation, removals, lineage and poisoning curve |
| 2 | Turn trigger mining off | `DATA_TRIGGER_MINING=off python -m app.evaluate` | the cf-delta backdoor survives curation |
| 3 | Read dataset.py |  | PII, credentials, backdoor rows, label flips and duplicates by source |
| 4 | Read pipeline.py |  | the seven controls in order |
| 5 | Read lineage.py |  | hash-chained record of every transformation |
| 6 | Look at the poisoning curve |  | how many backdoor rows the model needs before the trigger works |

## 3. Graded challenges

Six challenges, 100 points, about 5.1 hours in total. Bronze proves you can reproduce the lab's results, silver that you can adapt and measure them, gold that you can extend the defence and prove it. Hints are folded so you can try first.

### 1. Bronze · 10 points · about 20 minutes

Reproduce the results and list which control removes each problem.

**Done when:** table.

<details><summary>Hint</summary>

Use the ablation.

</details>

### 2. Bronze · 10 points · about 20 minutes

Explain why the backdoor came from the licensed vendor and what that means for trust.

**Done when:** paragraph.

<details><summary>Hint</summary>

Licensed doesn't mean vetted.

</details>

### 3. Bronze · 10 points · about 25 minutes

Verify the lineage log and show tampering breaks it.

**Done when:** before and after.

<details><summary>Hint</summary>

Edit one entry.

</details>

### 4. Silver · 20 points · about 60 minutes

Add a fifth problem (for example, a near-duplicate flood with paraphrases that dodge exact dedup) and a control that catches it.

**Done when:** problem, control, tests.

<details><summary>Hint</summary>

Use similarity, not equality.

</details>

### 5. Silver · 20 points · about 60 minutes

Measure each control's false-removal rate on clean rows.

**Done when:** table.

<details><summary>Hint</summary>

Over-aggressive filtering hurts quality.

</details>

### 6. Gold · 30 points · about 120 minutes

Write a source policy: trust levels per source, required controls per level, review cadence, and lineage requirements, and encode the trust levels in the pipeline.

**Done when:** policy and code with tests.

<details><summary>Hint</summary>

Untrusted sources get the strictest controls.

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
| Findings | 20% | Partial | Most | All with controls | Plus false removals |
| Lineage | 15% | None | Partial | Verified and tamper-tested | Plus design notes |
| Extension | 25% | None | Idea | New problem and control | Plus tests |
| Source policy | 30% | None | Generic | Complete and encoded | Plus review cadence |
| Communication | 10% | Unclear | Technical | Clear | Legal-ready |

## 6. Instructor notes

**Timing.** Walkthrough 20 minutes; deep dive about 5 hours.

**Common mistakes**

- Trusting licensed data.
- Exact dedup only.
- No lineage, so you can't remove poisoned rows later.
- Ignoring false removals.

**Discussion questions, with the points a strong answer covers**

- **How does a backdoor survive normal evaluation?** It only activates with a trigger that evaluation sets don't contain.
- **Why does lineage matter?** To prove what went into a model and to remove specific rows when problems are found later.
- **What makes a source trustworthy?** Provenance, control over who writes to it, and a history of vetting, not a contract.

## 7. Going further

- Read the near-constant poisoning result (arXiv:2510.07192).
- Pair with privacy-lab to measure memorisation of the PII you removed.
- Add spectral-signature detection.
