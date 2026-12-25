# program-kit: deep dive

**Goes with:** Academy Level 31 (Career and the AI security program), Attack Range Module 29, Field Manual *Running an AI security program*. Read the README first; this file assumes you have run the quick start.

This deep dive runs the kit as your first 90 days as AI security lead: maturity baseline, ranked roadmap, board metrics, and interview preparation.

Contents: [1. The engagement](#1-the-engagement) · [2. Guided walkthrough](#2-guided-walkthrough) · [3. Graded challenges](#3-graded-challenges) · [4. Scoring](#4-scoring) · [5. Write-up rubric](#5-write-up-rubric) · [6. Instructor notes](#6-instructor-notes) · [7. Going further](#7-going-further)

## 1. The engagement

**First 90 days.** You've joined a 3,000-person fintech as its first AI security lead. There is no inventory, 40 use cases and a board meeting in a quarter.

| In scope | Out of scope | Objectives |
|---|---|---|
| The kit's maturity, program, roles and interview modules | Real company data | Baseline and roadmap |
| Templates |  | Board report |
|  |  | 90-day plan |
|  |  | Interview readiness |

**Rules of engagement.** Everything runs locally against the lab's simulated systems. Never point the techniques at systems you don't own or aren't authorised to test. Record every command you run and its output: the write-up is graded on evidence.

## 2. Guided walkthrough

Work through these in order. The *expect* column is what a correct run shows; if you see something else, stop and work out why before moving on, because that gap is usually the lesson.

| # | Do this | Command | Expect |
|---|---|---|---|
| 1 | Score maturity | `python -m app.maturity data/acme-assessment.json` | weighted score and a prioritised roadmap |
| 2 | Run program KPIs | `python -m app.program data/acme-inventory.json` | coverage KPIs, staffing heuristic and board report |
| 3 | Check a role | `python -m app.roles "AI red teamer" 8 9 10 11 14` | what you still need for the role |
| 4 | Practise interviews | `python -m app.interview "ML platform / MLSecOps engineer"` | questions with key points |
| 5 | Open templates/ |  | charter with RACI, minimum standard, intake form, 90-day plan, resume bullets |
| 6 | Read the roadmap formula |  | priority = weight × gap ÷ effort |

## 3. Graded challenges

Six challenges, 100 points, about 5.1 hours in total. Bronze proves you can reproduce the lab's results, silver that you can adapt and measure them, gold that you can extend the defence and prove it. Hints are folded so you can try first.

### 1. Bronze · 10 points · about 20 minutes

Run the maturity and program modules on the sample data and explain the top three roadmap items.

**Done when:** explanation.

<details><summary>Hint</summary>

Weight, gap and effort.

</details>

### 2. Bronze · 10 points · about 20 minutes

Answer five interview questions and score yourself with the kit.

**Done when:** scores.

<details><summary>Hint</summary>

Note missed key points.

</details>

### 3. Bronze · 10 points · about 25 minutes

Fill the intake form template for two fictional use cases and tier them.

**Done when:** forms.

<details><summary>Hint</summary>

Data, autonomy, exposure.

</details>

### 4. Silver · 20 points · about 60 minutes

Create an assessment for a real or realistic organisation and produce its roadmap.

**Done when:** assessment and roadmap.

<details><summary>Hint</summary>

Be honest about levels.

</details>

### 5. Silver · 20 points · about 60 minutes

Write the board report for that organisation with three outcome metrics and asks.

**Done when:** report.

<details><summary>Hint</summary>

One page.

</details>

### 6. Gold · 30 points · about 120 minutes

Produce the 90-day plan and a portfolio (two lab write-ups, a role-tailored CV section) and do a mock interview with a peer using the kit's questions.

**Done when:** plan, portfolio and interview feedback.

<details><summary>Hint</summary>

Tie every plan item to risk reduction.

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
| Baseline and roadmap | 20% | None | Sample only | Own assessment | Plus dependencies |
| Board report | 20% | None | Activity metrics | Outcome metrics | Plus asks |
| Intake | 15% | None | Form | Tiered cases | Plus SLAs |
| Plan and portfolio | 35% | None | Partial | Complete | Plus mock interview |
| Communication | 10% | Unclear | Technical | Clear | Board-ready |

## 6. Instructor notes

**Timing.** Walkthrough 20 minutes; deep dive about 5 hours plus a mock interview.

**Common mistakes**

- Activity metrics for boards.
- Trying to test everything first.
- Slow intake.
- Generic CVs.

**Discussion questions, with the points a strong answer covers**

- **What are good board metrics?** Outcome metrics with trends and targets, such as high-tier systems reviewed, time to contain, governed AI spend.
- **How do you prioritise?** Weight × gap ÷ effort, adjusted for dependencies.
- **What gets interviews?** Artefacts: write-ups, tools, disclosed findings, tailored to the role.

## 7. Going further

- Read the NIST AI RMF Playbook for governance actions.
- Interview an AI security lead about their first 90 days.
- Publish one lab write-up.
