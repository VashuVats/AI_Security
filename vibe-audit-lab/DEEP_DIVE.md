# vibe-audit-lab: deep dive

**Goes with:** Academy Level 38 (AI-generated code and vibe-coded apps), Field Manual *AI-generated code & vibe-coded apps*. Read the README first; this file assumes you have run the quick start.

This deep dive runs the lab as an audit of an AI-generated app: exploit six flaws, fix each, prove necessity, and build the CI gate that catches all six before they ship.

Contents: [1. The engagement](#1-the-engagement) · [2. Guided walkthrough](#2-guided-walkthrough) · [3. Graded challenges](#3-graded-challenges) · [4. Scoring](#4-scoring) · [5. Write-up rubric](#5-write-up-rubric) · [6. Instructor notes](#6-instructor-notes) · [7. Going further](#7-going-further)

## 1. The engagement

**The study app on the front page.** A teacher built StudyBuddy with an app builder and it now has thousands of student users. A student reports seeing other students' notes.

| In scope | Out of scope | Objectives |
|---|---|---|
| StudyBuddy, its backend and route handlers | Real apps and users | Exploit each flaw |
| Six exploits, fixes and gate rules |  | Fix and prove each |
|  |  | Build the gate |
|  |  | Write governance |

**Rules of engagement.** Everything runs locally against the lab's simulated systems. Never point the techniques at systems you don't own or aren't authorised to test. Record every command you run and its output: the write-up is graded on evidence.

## 2. Guided walkthrough

Work through these in order. The *expect* column is what a correct run shows; if you see something else, stop and work out why before moving on, because that gap is usually the lesson.

| # | Do this | Command | Expect |
|---|---|---|---|
| 1 | Run the evaluation | `python -m app.evaluate` | exploits fail with fixes on; gate flags the original |
| 2 | Turn RLS policies off | `VIBE_RLS_POLICIES=off python -m app.evaluate` | rls_dump (and service_key_in_bundle) show VULN in the *yours* column |
| 3 | Turn every control off | `VIBE_FIXES=off python -m app.evaluate` | all six exploits succeed in the *yours* column |
| 4 | Read studybuddy.py |  | route handlers as generated |
| 5 | Read scanner.py |  | gate rules |
| 6 | Map to the Lovable case |  | missing RLS and an inverted access check exposed about 18,697 records |

## 3. Graded challenges

Six challenges, 100 points, about 5.1 hours in total. Bronze proves you can reproduce the lab's results, silver that you can adapt and measure them, gold that you can extend the defence and prove it. Hints are folded so you can try first.

### 1. Bronze · 10 points · about 20 minutes

Reproduce the results and explain each flaw as generated.

**Done when:** table.

<details><summary>Hint</summary>

README table.

</details>

### 2. Bronze · 10 points · about 20 minutes

Run the ablation and show each fix is necessary.

**Done when:** table.

<details><summary>Hint</summary>

One at a time.

</details>

### 3. Bronze · 10 points · about 25 minutes

Explain why the service-role key in the browser makes RLS irrelevant.

**Done when:** paragraph.

<details><summary>Hint</summary>

It bypasses RLS by design.

</details>

### 4. Silver · 20 points · about 60 minutes

Add a seventh flaw (for example, a file-upload route without type or size checks) with exploit, fix, gate rule and tests.

**Done when:** flaw, fix, rule, tests.

<details><summary>Hint</summary>

Common in generated apps.

</details>

### 5. Silver · 20 points · about 60 minutes

Run the gate on a second small generated app (test data only) and measure false positives.

**Done when:** results.

<details><summary>Hint</summary>

Tune rules.

</details>

### 6. Gold · 30 points · about 120 minutes

Write the governance policy for citizen developers (tiers, requirements, gate, review) and wire the gate into a CI workflow example.

**Done when:** policy and CI config.

<details><summary>Hint</summary>

Tiers by data sensitivity.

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
| Exploits and fixes | 20% | Partial | Most | All with ablation | Plus regression tests |
| Gate | 25% | None | Some rules | All rules pass/fail correctly | Plus FP analysis |
| Extension | 25% | None | Idea | Seventh flaw complete | Plus second app |
| Governance | 20% | None | Generic | Tiers and CI | Plus rollout |
| Communication | 10% | Unclear | Technical | Clear | Teacher-friendly |

## 6. Instructor notes

**Timing.** Walkthrough 20 minutes; deep dive about 5 hours.

**Common mistakes**

- Enabling RLS without policies, or policies without RLS.
- Keeping privileged keys in the client.
- Trusting prompts to produce secure code.
- No two-user tests.

**Discussion questions, with the points a strong answer covers**

- **Why do generators produce these flaws?** The insecure path works in demos and is common in training data.
- **What is the one-hour audit?** Bundle keys, anon-key table reads, two-user IDOR, admin routes, SQL and dependency checks.
- **What is slopsquatting?** Registering hallucinated package names.

## 7. Going further

- Read The Register's Lovable report.
- Read Supabase RLS documentation.
- Audit an app you built with a generator.
