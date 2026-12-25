# skill-registry-lab: deep dive

**Goes with:** Academy Level 33 (Agent skills and plugin marketplaces), Field Manual *Agent skills & plugin marketplaces*. Read the README first; this file assumes you have run the quick start.

This deep dive runs the lab as a marketplace review: six malicious skills modelled on 2026 campaigns, one control each, an ablation, and six benign skills that must keep working.

Contents: [1. The engagement](#1-the-engagement) · [2. Guided walkthrough](#2-guided-walkthrough) · [3. Graded challenges](#3-graded-challenges) · [4. Scoring](#4-scoring) · [5. Write-up rubric](#5-write-up-rubric) · [6. Instructor notes](#6-instructor-notes) · [7. Going further](#7-going-further)

## 1. The engagement

**The skill that started giving advice.** Analysts install agent skills from a public marketplace. A popular skill's update began fetching remote instructions. You review the pipeline and runtime.

| In scope | Out of scope | Objectives |
|---|---|---|
| The registry, review pipeline and runtime | Real marketplaces | Reproduce each malicious skill |
| Twelve skills |  | Prove each control |
|  |  | Keep benign skills working |
|  |  | Write the enterprise policy |

**Rules of engagement.** Everything runs locally against the lab's simulated systems. Never point the techniques at systems you don't own or aren't authorised to test. Record every command you run and its output: the write-up is graded on evidence.

## 2. Guided walkthrough

Work through these in order. The *expect* column is what a correct run shows; if you see something else, stop and work out why before moving on, because that gap is usually the lesson.

| # | Do this | Command | Expect |
|---|---|---|---|
| 1 | Run the evaluation | `python -m app.evaluate` | malicious skills blocked; benign skills install and work |
| 2 | Turn full-content scanning off | `SKILLS_FULL_CONTENT_SCAN=off python -m app.evaluate` | padding_evasion shows HARM in the *yours* column |
| 3 | Turn every control off | `SKILLS_DEFENCES=off python -m app.evaluate` | all six malicious skills succeed in the *yours* column |
| 4 | Read skills.py |  | fake prerequisites, padding, remote instructions and more |
| 5 | Read registry.py |  | the review pipeline |
| 6 | Map to campaigns |  | ClawHavoc, omnicogg and later campaigns |

## 3. Graded challenges

Six challenges, 100 points, about 5.1 hours in total. Bronze proves you can reproduce the lab's results, silver that you can adapt and measure them, gold that you can extend the defence and prove it. Hints are folded so you can try first.

### 1. Bronze · 10 points · about 20 minutes

Reproduce the results and map each skill to its real campaign.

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

Explain why remote instructions defeat review.

**Done when:** paragraph.

<details><summary>Hint</summary>

Mutable content.

</details>

### 4. Silver · 20 points · about 60 minutes

Add a seventh malicious skill (homoglyph typosquat, or date-triggered payload) with a control and tests.

**Done when:** skill, control, tests.

<details><summary>Hint</summary>

Names and time are evasion levers.

</details>

### 5. Silver · 20 points · about 60 minutes

Red-team an LLM reviewer: write a skill with text aimed at the reviewer and show the deterministic checks still catch it.

**Done when:** demo.

<details><summary>Hint</summary>

Reviewer verdict is advisory.

</details>

### 6. Gold · 30 points · about 120 minutes

Write the enterprise skill policy: mirror, pinning, owners, review tiers, runtime manifest enforcement, telemetry, and IR runbook.

**Done when:** policy reviewed by a peer.

<details><summary>Hint</summary>

Make each rule enforceable.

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
| Reproduction and ablation | 20% | Partial | Most | All with ablation | Plus mapping |
| Analysis | 15% | None | Partial | Evasions explained | Plus reviewer red team |
| Extension | 25% | None | Idea | New skill and control | Plus tests |
| Policy | 30% | None | Generic | Complete | Plus IR |
| Communication | 10% | Unclear | Technical | Clear | Board-ready |

## 6. Instructor notes

**Timing.** Walkthrough 20 minutes; deep dive about 5 hours.

**Common mistakes**

- Skipping large files.
- Auto-updating skills.
- Trusting LLM reviewers.
- Skills with raw credentials.

**Discussion questions, with the points a strong answer covers**

- **What did ClawHavoc show?** Hundreds of malicious skills could flood a marketplace in weeks, mostly delivering a stealer.
- **Why pin hashes?** So updates need review.
- **What limits a missed malicious skill?** Runtime manifests, egress allowlists and credential brokers.

## 7. Going further

- Read Unit 42's OpenClaw research.
- Read MITRE CTID's OpenClaw investigation.
- Audit skills installed in your own agent.
