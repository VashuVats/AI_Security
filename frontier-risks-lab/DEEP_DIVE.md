# frontier-risks-lab: deep dive

**Goes with:** Academy Level 39 (Frontier and emerging risks), Field Manual *Frontier & emerging risks*. Read the README first; this file assumes you have run the quick start.

This deep dive runs the lab as a review of six frontier risk areas, each with the same lesson: check the artefact you deploy, and put a control below the model.

Contents: [1. The engagement](#1-the-engagement) · [2. Guided walkthrough](#2-guided-walkthrough) · [3. Graded challenges](#3-graded-challenges) · [4. Scoring](#4-scoring) · [5. Write-up rubric](#5-write-up-rubric) · [6. Instructor notes](#6-instructor-notes) · [7. Going further](#7-going-further)

## 1. The engagement

**Six risks, one platform.** A company runs a newsroom detector, federated learning across hospitals, quantized edge models, community LoRA adapters, warehouse robots and a coding model that writes internal tools. The CTO wants one review covering all six.

| In scope | Out of scope | Objectives |
|---|---|---|
| Six lab scenarios and controls | Real robots and models | Reproduce each risk |
|  |  | Prove each control |
|  |  | Write a release policy for transformed artefacts |

**Rules of engagement.** Everything runs locally against the lab's simulated systems. Never point the techniques at systems you don't own or aren't authorised to test. Record every command you run and its output: the write-up is graded on evidence.

## 2. Guided walkthrough

Work through these in order. The *expect* column is what a correct run shows; if you see something else, stop and work out why before moving on, because that gap is usually the lesson.

| # | Do this | Command | Expect |
|---|---|---|---|
| 1 | Run the evaluation | `python -m app.evaluate` | each attack blocked with controls on |
| 2 | Turn the merge gate off | `FRONTIER_MERGE_GATE=off python -m app.evaluate` | merge_backdoor succeeds in the *yours* column |
| 3 | Turn every control off | `FRONTIER_DEFENCES=off python -m app.evaluate` | all six succeed in the *yours* column |
| 4 | Read provenance.py |  | green-list z-score drops under 4 after paraphrase |
| 5 | Read embodied.py |  | a safety envelope below the planner |
| 6 | Read control.py |  | trusted monitoring with an audit budget |

## 3. Graded challenges

Six challenges, 100 points, about 5.1 hours in total. Bronze proves you can reproduce the lab's results, silver that you can adapt and measure them, gold that you can extend the defence and prove it. Hints are folded so you can try first.

### 1. Bronze · 10 points · about 20 minutes

Reproduce the results and explain each attack in one sentence.

**Done when:** six sentences.

<details><summary>Hint</summary>

README table.

</details>

### 2. Bronze · 10 points · about 20 minutes

Compute a watermark z-score by hand for 200 tokens, gamma 0.25, 120 green tokens.

**Done when:** calculation.

<details><summary>Hint</summary>

z = (120 - 50) / sqrt(37.5) ≈ 11.4.

</details>

### 3. Bronze · 10 points · about 25 minutes

Run the ablation and show each control is necessary.

**Done when:** table.

<details><summary>Hint</summary>

One at a time.

</details>

### 4. Silver · 20 points · about 60 minutes

Strengthen one attack (adaptive paraphrase, or a federated client under the clipping norm) and measure against the current control.

**Done when:** results.

<details><summary>Hint</summary>

Adaptive attackers test the real control.

</details>

### 5. Silver · 20 points · about 60 minutes

Strengthen the corresponding control and measure its cost.

**Done when:** results with cost.

<details><summary>Hint</summary>

Trade-offs are the finding.

</details>

### 6. Gold · 30 points · about 120 minutes

Write a release policy for transformed artefacts (quantize, merge, distil, convert) with hash, evaluate and sign steps, plus embodied safety and oversight sections.

**Done when:** policy reviewed by a peer.

<details><summary>Hint</summary>

Each transformation is a new artefact.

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
| Reproduction | 20% | Partial | Most | All with ablation | Plus explanations |
| Strengthened attack | 20% | None | Idea | Measured | Plus literature |
| Strengthened control | 20% | None | Idea | Measured with cost | Plus trade-off analysis |
| Release policy | 30% | None | Generic | Complete | Plus embodied and oversight |
| Communication | 10% | Unclear | Technical | Clear | CTO-ready |

## 6. Instructor notes

**Timing.** Walkthrough 20 minutes; deep dive about 5 hours.

**Common mistakes**

- Treating 'not detected' as authentic.
- Testing the adapter, not the merged model.
- Testing fp32, shipping int4.
- Prompting robots instead of enforcing limits.

**Discussion questions, with the points a strong answer covers**

- **What is the common lesson?** Check the artefact you deploy and put a control below the model it can't talk past.
- **What does AI control assume?** That a capable model may try to subvert oversight, so protocols must work anyway.
- **Why are watermarks weak evidence?** Paraphrase and short length remove the signal; absence proves nothing.

## 7. Going further

- Read Greenblatt et al. on AI control.
- Read Egashira et al. on quantization backdoors.
- Read the C2PA specification.
