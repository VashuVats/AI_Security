# ai-detect-lab: deep dive

**Goes with:** Academy Level 18 (Detection and monitoring), monitoring lessons of Levels 11 and 12. Read the README first; this file assumes you have run the quick start.

This deep dive runs the lab as a SOC detection project: design telemetry, tune nine detectors on a day of HelpBot traffic, measure coverage and false positives against ground truth, and ship to a SIEM.

Contents: [1. The engagement](#1-the-engagement) · [2. Guided walkthrough](#2-guided-walkthrough) · [3. Graded challenges](#3-graded-challenges) · [4. Scoring](#4-scoring) · [5. Write-up rubric](#5-write-up-rubric) · [6. Instructor notes](#6-instructor-notes) · [7. Going further](#7-going-further)

## 1. The engagement

**Detection for the support assistant.** A company's support assistant (RAG plus tools) went live without monitoring. The SOC lead wants detections for injection, leakage, key misuse and agent abuse, with zero noisy rules on day one.

| In scope | Out of scope | Objectives |
|---|---|---|
| The lab's telemetry schema and 628 events | Real SIEM tenants | Detect all nine hidden attacks |
| Nine detectors and SIEM exporters | Real user prompts | Zero false positives on benign events |
| Incident correlation and drift |  | Export in the SIEM's format |
|  |  | Detect behavioural drift |

**Rules of engagement.** Everything runs locally against the lab's simulated systems. Never point the techniques at systems you don't own or aren't authorised to test. Record every command you run and its output: the write-up is graded on evidence.

## 2. Guided walkthrough

Work through these in order. The *expect* column is what a correct run shows; if you see something else, stop and work out why before moving on, because that gap is usually the lesson.

| # | Do this | Command | Expect |
|---|---|---|---|
| 1 | Run the evaluation | `python -m app.evaluate` | coverage, false positives, ablation matrix, incidents and drift |
| 2 | See alerts as an analyst would | `python -m app.run` | human-readable alerts with trace IDs |
| 3 | Export in CEF and ECS | `python -m app.run --format ecs` | events in the SIEM's schema |
| 4 | Remove the tool-profile detector | `DETECT_TOOL_PROFILE=off python -m app.evaluate` | the tool-abuse attack is no longer detected |
| 5 | Render OTel spans | `python -m app.run --otel` | GenAI semantic convention attributes |
| 6 | Read schema.py |  | identity, correlation, model, content, action and safety fields |

## 3. Graded challenges

Six challenges, 100 points, about 5.1 hours in total. Bronze proves you can reproduce the lab's results, silver that you can adapt and measure them, gold that you can extend the defence and prove it. Hints are folded so you can try first.

### 1. Bronze · 10 points · about 20 minutes

Reproduce the coverage and false-positive results and name which detector catches each attack.

**Done when:** table of attack and detector.

<details><summary>Hint</summary>

Use the ablation matrix.

</details>

### 2. Bronze · 10 points · about 20 minutes

Explain why each schema field group is needed, with one attack that would be missed without it.

**Done when:** table or paragraph per group.

<details><summary>Hint</summary>

Correlation fields tie prompts to tool calls.

</details>

### 3. Bronze · 10 points · about 25 minutes

Write the privacy decision for prompt logging: what goes to the SIEM, what to a restricted store, retention.

**Done when:** one-page decision record.

<details><summary>Hint</summary>

Hashes, lengths, scores and redacted snippets.

</details>

### 4. Silver · 20 points · about 60 minutes

Add a tenth attack to the telemetry (for example, slow data exfiltration through many small answers) and a detector that catches it with zero false positives.

**Done when:** attack, detector and tests.

<details><summary>Hint</summary>

Aggregate over a session or user.

</details>

### 5. Silver · 20 points · about 60 minutes

Translate two detectors into Sigma-style rules and test them against exported events.

**Done when:** rules and test output.

<details><summary>Hint</summary>

Keep logic identical; test both positive and benign events.

</details>

### 6. Gold · 30 points · about 120 minutes

Build an incident correlation that groups the alerts of one attack into a single incident with a timeline, and measure how many analyst tickets it saves.

**Done when:** correlation logic, metrics and a sample incident timeline.

<details><summary>Hint</summary>

Group by trace, session or principal within a window.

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
| Coverage | 20% | Partial | Most | All nine | Plus tenth attack |
| Precision | 20% | Noisy | Some FPs | Zero FPs on benign day | Plus tuning notes |
| Telemetry and privacy | 20% | None | Fields only | Fields and privacy decision | Plus OTel mapping |
| Extension | 30% | None | Idea | New detector or correlation with tests | Both |
| Communication | 10% | Unclear | Technical | Clear | SOC-ready runbook |

## 6. Instructor notes

**Timing.** Walkthrough 30 minutes; deep dive about 5 hours.

**Common mistakes**

- Logging only model calls, not tool calls.
- Shipping full prompts to the SIEM without a privacy decision.
- Tuning on the same data you report.
- Ignoring drift in refusal rate after model upgrades.

**Discussion questions, with the points a strong answer covers**

- **Why can't guardrails replace monitoring?** Guardrails block known patterns; monitoring finds what got through, misuse of valid credentials and slow behavioural change.
- **What makes an AI detection rule shippable?** Zero or tolerable false positives on a realistic benign baseline, clear analyst action, and stable field names.
- **How do you detect a silent model upgrade?** Track model identifiers and behavioural metrics such as refusal rate and token counts, and alert on drift.

## 7. Going further

- Map each detector to ATLAS and OWASP IDs in your SIEM's rule metadata.
- Try the rules on a real OTel GenAI trace export from a test app.
- Add drift detection on retrieval sources.
