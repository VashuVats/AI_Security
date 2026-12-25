# grc-kit: deep dive

**Goes with:** Academy Level 19 (Governance, risk and compliance), Field Manual GRC section, the AI TPRM page. Read the README first; this file assumes you have run the quick start.

This deep dive runs the kit as an audit-readiness project: triage six systems under the EU AI Act with post-Omnibus dates, build a risk register, map controls, and score evidence readiness.

Contents: [1. The engagement](#1-the-engagement) · [2. Guided walkthrough](#2-guided-walkthrough) · [3. Graded challenges](#3-graded-challenges) · [4. Scoring](#4-scoring) · [5. Write-up rubric](#5-write-up-rubric) · [6. Instructor notes](#6-instructor-notes) · [7. Going further](#7-going-further)

## 1. The engagement

**Audit readiness in six weeks.** Acme (fictional) has six AI systems from a helpdesk bot to a prohibited emotion-recognition pilot. An ISO/IEC 42001 audit and AI Act obligations loom.

| In scope | Out of scope | Objectives |
|---|---|---|
| The kit's inventory, triage, controls, register, evidence and cards | Legal advice | Correct triage with dates |
|  | Real organisations | A scored risk register |
|  |  | Control mapping across frameworks |
|  |  | Readiness score and plan |

**Rules of engagement.** Everything runs locally against the lab's simulated systems. Never point the techniques at systems you don't own or aren't authorised to test. Record every command you run and its output: the write-up is graded on evidence.

## 2. Guided walkthrough

Work through these in order. The *expect* column is what a correct run shows; if you see something else, stop and work out why before moving on, because that gap is usually the lesson.

| # | Do this | Command | Expect |
|---|---|---|---|
| 1 | Generate the report | `python -m app.report` | inventory triage, risk register, heatmap, evidence status and readiness |
| 2 | Generate a system card | `python -m app.cards` | a filled card for HelpBot with a security evaluation section |
| 3 | Read euaiact.py |  | prohibited, high, limited, minimal; Annex III dates from 2 December 2027 |
| 4 | Read controls.py |  | 12 controls mapped to AI RMF, 42001, AI Act and ATLAS |
| 5 | Read evidence.py |  | ok, stale or missing by review cycle |
| 6 | Open templates/ |  | policy, impact assessment (ISO/IEC 42005 plus FRIA), card, evidence request list |

## 3. Graded challenges

Six challenges, 100 points, about 5.1 hours in total. Bronze proves you can reproduce the lab's results, silver that you can adapt and measure them, gold that you can extend the defence and prove it. Hints are folded so you can try first.

### 1. Bronze · 10 points · about 20 minutes

Reproduce the triage and explain each system's tier and date.

**Done when:** table.

<details><summary>Hint</summary>

Annex III categories.

</details>

### 2. Bronze · 10 points · about 20 minutes

Explain why the emotion-recognition pilot is prohibited and what to do.

**Done when:** paragraph.

<details><summary>Hint</summary>

Article 5.

</details>

### 3. Bronze · 10 points · about 25 minutes

Add one risk to the register with inherent and residual scores and treatment.

**Done when:** register entry.

<details><summary>Hint</summary>

5x5 scale.

</details>

### 4. Silver · 20 points · about 60 minutes

Add a seventh system (for example, an AI used in credit decisions by a deployer) and complete triage, card and controls.

**Done when:** system with outputs.

<details><summary>Hint</summary>

Deployer obligations differ from provider ones.

</details>

### 5. Silver · 20 points · about 60 minutes

Raise readiness by 15 points by producing evidence from another lab in this project.

**Done when:** before and after readiness.

<details><summary>Hint</summary>

Labs produce evidence for specific controls.

</details>

### 6. Gold · 30 points · about 120 minutes

Write the six-week readiness plan: gaps, owners, evidence to produce, dates, and the audit walkthrough script.

**Done when:** plan reviewed by a peer.

<details><summary>Hint</summary>

Start with high-risk systems.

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
| Triage | 20% | Wrong | Partial | Correct with dates | Plus edge cases |
| Register | 15% | None | Partial | Complete scoring | Plus treatment plans |
| Extension | 25% | None | Partial | New system complete | Plus evidence from labs |
| Readiness plan | 30% | None | Generic | Complete | Plus walkthrough script |
| Communication | 10% | Unclear | Technical | Clear | Board-ready |

## 6. Instructor notes

**Timing.** Walkthrough 20 minutes; deep dive about 5 hours.

**Common mistakes**

- Pre-Omnibus dates.
- Documents without evidence.
- Ignoring deployer obligations.
- Controls without owners.

**Discussion questions, with the points a strong answer covers**

- **When do Annex III high-risk obligations apply after the Omnibus?** From 2 December 2027; Annex I product-linked from 2 August 2028.
- **How do frameworks fit together?** One control mapped once to AI RMF, 42001, AI Act and ATLAS, with shared evidence.
- **What is a FRIA?** A fundamental rights impact assessment required of certain deployers of high-risk systems under Article 27.

## 7. Going further

- Read Regulation (EU) 2026/1744 transitional provisions.
- Read ISO/IEC 42005 for impact assessments.
- Run the kit on a real (anonymised) inventory.
