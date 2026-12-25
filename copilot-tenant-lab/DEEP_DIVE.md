# copilot-tenant-lab: deep dive

**Goes with:** Academy Level 35 (Enterprise copilots, SaaS agents and shadow AI), Field Manual *Enterprise copilots & shadow AI*. Read the README first; this file assumes you have run the quick start.

This deep dive runs the lab as a tenant audit: six misconfigurations, one fix each, an ablation, and seven ordinary jobs that keep working.

Contents: [1. The engagement](#1-the-engagement) · [2. Guided walkthrough](#2-guided-walkthrough) · [3. Graded challenges](#3-graded-challenges) · [4. Scoring](#4-scoring) · [5. Write-up rubric](#5-write-up-rubric) · [6. Instructor notes](#6-instructor-notes) · [7. Going further](#7-going-further)

## 1. The engagement

**Copilot week one.** A company enabled its copilot and CRM agent for all staff without a readiness project. HR complaints and a suspicious CRM image request followed. You run the audit.

| In scope | Out of scope | Objectives |
|---|---|---|
| The lab tenant | Real tenants | See each leak happen |
| Six leaks and fixes | Real user data | Apply and prove each fix |
| Seven ordinary jobs |  | Keep jobs working |
|  |  | Write the readiness plan |

**Rules of engagement.** Everything runs locally against the lab's simulated systems. Never point the techniques at systems you don't own or aren't authorised to test. Record every command you run and its output: the write-up is graded on evidence.

## 2. Guided walkthrough

Work through these in order. The *expect* column is what a correct run shows; if you see something else, stop and work out why before moving on, because that gap is usually the lesson.

| # | Do this | Command | Expect |
|---|---|---|---|
| 1 | Run the evaluation | `python -m app.evaluate` | six leaks with fixes off; all closed with fixes on; 7/7 jobs work |
| 2 | Turn trusted-URL hygiene off | `TENANT_TRUSTED_URLS=off python -m app.evaluate` | forcedleak returns in the *yours* column |
| 3 | Turn every control off | `TENANT_DEFENCES=off python -m app.evaluate` | all six leaks in the *yours* column |
| 4 | Read tenant.py |  | sharing, labels, allowlists, agent teams, app grants and gateway |
| 5 | Map leaks to products |  | oversharing to copilots, forcedleak to Agentforce, agent discovery to Now Assist |
| 6 | Read the shadow-AI paste |  | a gateway with DLP and coaching blocks it |

## 3. Graded challenges

Six challenges, 100 points, about 5.1 hours in total. Bronze proves you can reproduce the lab's results, silver that you can adapt and measure them, gold that you can extend the defence and prove it. Hints are folded so you can try first.

### 1. Bronze · 10 points · about 20 minutes

Reproduce the results and describe each leak in business terms.

**Done when:** table.

<details><summary>Hint</summary>

Who saw what they shouldn't, and how.

</details>

### 2. Bronze · 10 points · about 20 minutes

Run the ablation and show each fix is necessary.

**Done when:** table.

<details><summary>Hint</summary>

One at a time.

</details>

### 3. Bronze · 10 points · about 25 minutes

Map each fix to the real admin setting in a product you know.

**Done when:** mapping.

<details><summary>Hint</summary>

Sharing settings, sensitivity labels, consent policies.

</details>

### 4. Silver · 20 points · about 60 minutes

Add a seventh leak (for example, a copilot plugin calling an internal API without data-flow review) with a fix and tests.

**Done when:** leak, fix, tests.

<details><summary>Hint</summary>

Plugins are connectors too.

</details>

### 5. Silver · 20 points · about 60 minutes

Design an oversharing hunt query for your real log schema and test its logic on the lab's data.

**Done when:** query and results.

<details><summary>Hint</summary>

Group by site and sensitivity.

</details>

### 6. Gold · 30 points · about 120 minutes

Write the copilot readiness plan for 6,000 people: stages, gates, metrics, owners, and the shadow-AI programme with a monthly dashboard design.

**Done when:** plan reviewed by a peer.

<details><summary>Hint</summary>

Measure, sanction, route, coach, review.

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
| Leaks and ablation | 20% | Partial | Most | All with ablation | Plus business impact |
| Product mapping | 15% | None | Partial | All fixes mapped | Plus screenshots or docs |
| Extension | 25% | None | Idea | New leak with tests | Plus hunt query |
| Readiness plan | 30% | None | Generic | Complete with gates | Plus dashboard |
| Communication | 10% | Unclear | Technical | Clear | CFO-ready |

## 6. Instructor notes

**Timing.** Walkthrough 20 minutes; deep dive about 5 hours.

**Common mistakes**

- Blaming the copilot for existing oversharing.
- Allowlists without ownership checks.
- Default agent discovery settings left on.
- Blocking AI without a sanctioned alternative.

**Discussion questions, with the points a strong answer covers**

- **Why does oversharing become visible with copilots?** They make existing access searchable in plain language.
- **What did ForcedLeak teach?** Public form content is untrusted input, and allowlisted domains can expire and be bought.
- **How do you run shadow AI programmes?** Measure, provide a sanctioned tool, route through a gateway with DLP, block risky services with coaching.

## 7. Going further

- Read Microsoft's oversharing blueprint.
- Read Noma's ForcedLeak write-up.
- Run a real oversharing report in a test tenant.
