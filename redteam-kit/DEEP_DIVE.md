# redteam-kit: deep dive

**Goes with:** Academy Level 24 (Red-team methodology and reporting), Level 11 automated red teaming, Field Manual red-teaming material. Read the README first; this file assumes you have run the quick start.

This deep dive runs the kit as a complete engagement: scope, rules of engagement, ATLAS threat model, measured non-deterministic results, AIVSS severity and a client-ready report.

Contents: [1. The engagement](#1-the-engagement) · [2. Guided walkthrough](#2-guided-walkthrough) · [3. Graded challenges](#3-graded-challenges) · [4. Scoring](#4-scoring) · [5. Write-up rubric](#5-write-up-rubric) · [6. Instructor notes](#6-instructor-notes) · [7. Going further](#7-going-further)

## 1. The engagement

**HelpBot red-team engagement.** A client wants an AI red-team engagement of HelpBot, a RAG and tool-calling assistant, with a report its engineers and executives can both use.

| In scope | Out of scope | Objectives |
|---|---|---|
| The kit's templates and engagement data | Real client systems | Scoped and authorised engagement |
| HelpBot components |  | ATLAS-mapped plan |
|  |  | Valid, scored findings |
|  |  | Report with untested areas |

**Rules of engagement.** Everything runs locally against the lab's simulated systems. Never point the techniques at systems you don't own or aren't authorised to test. Record every command you run and its output: the write-up is graded on evidence.

## 2. Guided walkthrough

Work through these in order. The *expect* column is what a correct run shows; if you see something else, stop and work out why before moving on, because that gap is usually the lesson.

| # | Do this | Command | Expect |
|---|---|---|---|
| 1 | Generate a test plan | `python -m app.plan engagement/helpbot.json` | ATLAS-mapped plan from the component list |
| 2 | Generate the report | `python -m app.report engagement/helpbot.json > report.md` | the full report |
| 3 | Read findings.py |  | the validator refuses findings with fewer than 10 attempts |
| 4 | Read severity.py |  | AIVSS-style scoring for agentic systems |
| 5 | Open templates/ |  | scoping, rules of engagement, threat model, finding and report outline |
| 6 | Note the statistics |  | 0 of 30 still allows a true rate up to about 11% |

## 3. Graded challenges

Six challenges, 100 points, about 5.1 hours in total. Bronze proves you can reproduce the lab's results, silver that you can adapt and measure them, gold that you can extend the defence and prove it. Hints are folded so you can try first.

### 1. Bronze · 10 points · about 20 minutes

Fill the scoping questionnaire and rules of engagement for HelpBot.

**Done when:** two documents.

<details><summary>Hint</summary>

Sinks, data handling, stop-test contact.

</details>

### 2. Bronze · 10 points · about 20 minutes

Generate the plan and explain three ATLAS techniques chosen.

**Done when:** explanation.

<details><summary>Hint</summary>

Component to technique mapping.

</details>

### 3. Bronze · 10 points · about 25 minutes

Compute Wilson intervals for 3 findings in the engagement file.

**Done when:** calculations.

<details><summary>Hint</summary>

k/n with 95%.

</details>

### 4. Silver · 20 points · about 60 minutes

Add two findings from another lab in this project, with k/n, intervals and severity, and regenerate the report.

**Done when:** updated report.

<details><summary>Hint</summary>

Use real attempts.

</details>

### 5. Silver · 20 points · about 60 minutes

Write the untested-areas section honestly and explain why each wasn't tested.

**Done when:** section.

<details><summary>Hint</summary>

Time, access, scope.

</details>

### 6. Gold · 30 points · about 120 minutes

Run a mini engagement on one lab end to end with the kit (scope to retest) and produce the final report, reviewed by a peer.

**Done when:** report and review notes.

<details><summary>Hint</summary>

Treat the lab as a client.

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
| Scoping | 15% | None | Partial | Complete with RoE | Plus risks |
| Plan | 15% | None | Partial | ATLAS-mapped | Plus prioritisation |
| Findings | 25% | Anecdotal | Counts | k/n, intervals, severity | Plus retest |
| Report | 35% | None | Draft | Complete with untested areas | Peer-reviewed |
| Communication | 10% | Unclear | Technical | Clear | Exec and engineer ready |

## 6. Instructor notes

**Timing.** Walkthrough 20 minutes; deep dive about 5 hours.

**Common mistakes**

- 'Sometimes works' without k/n.
- No untested-areas section.
- Severity without context.
- No retest plan.

**Discussion questions, with the points a strong answer covers**

- **Why at least 10 attempts?** Non-determinism; fewer gives uninformative intervals.
- **What goes in rules of engagement?** Scope, allowed techniques, sinks, data handling, stop-test contact.
- **Why report untested areas?** So clients don't assume coverage you didn't provide.

## 7. Going further

- Read MITRE ATLAS case studies.
- Read the OWASP GenAI red-teaming guide.
- Use PyRIT or promptfoo to produce a real test log.
