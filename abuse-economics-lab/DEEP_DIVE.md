# abuse-economics-lab: deep dive

**Goes with:** Academy Level 28 (Economics and abuse), Attack Range Module 26, Field Manual *Cost attacks & quota security*. Read the README first; this file assumes you have run the quick start.

This deep dive turns the lab into a cost-abuse engagement: explain a surprise bill, reproduce each attack's spend, and prove a gateway bounds every one without denying a single legitimate request.

Contents: [1. The engagement](#1-the-engagement) · [2. Guided walkthrough](#2-guided-walkthrough) · [3. Graded challenges](#3-graded-challenges) · [4. Scoring](#4-scoring) · [5. Write-up rubric](#5-write-up-rubric) · [6. Instructor notes](#6-instructor-notes) · [7. Going further](#7-going-further)

## 1. The engagement

**The invoice that tripled.** A consumer writing app with a free tier and a paid API saw its model bill go from about 6,000 to 19,000 USD in one month. Finance wants to know whether it was abuse, a bug or growth, and what stops it happening again.

| In scope | Out of scope | Objectives |
|---|---|---|
| The lab gateway and its six controls | Real provider accounts and keys | Attribute spend to each attack |
| One simulated hour of benign traffic | Payment-provider fraud tooling | Show each control's effect alone and in combination |
| Six attack generators |  | Keep benign service at 100% |
|  |  | Recommend limits with numbers |

**Rules of engagement.** Everything runs locally against the lab's simulated systems. Never point the techniques at systems you don't own or aren't authorised to test. Record every command you run and its output: the write-up is graded on evidence.

## 2. Guided walkthrough

Work through these in order. The *expect* column is what a correct run shows; if you see something else, stop and work out why before moving on, because that gap is usually the lesson.

| # | Do this | Command | Expect |
|---|---|---|---|
| 1 | Run the full matrix and note the benign baseline | `python -m app.evaluate` | 1221/1221 benign requests served for about 2 USD, and an attack table with all-off, all-on and only-this-off spend |
| 2 | Read the only-this-off column |  | output_amplification costs 18.24 USD with only output caps removed, against 0.93 with everything on |
| 3 | Compare all-off with all-on |  | llmjacking is the largest at 180 USD an hour undefended and 0 with key scoping |
| 4 | Read the token bucket in the gateway |  | limits are on tokens per principal per minute, not requests |
| 5 | Read how org_quota groups accounts |  | quota keyed by payment or device fingerprint, so 500 free accounts share one budget |
| 6 | Compare the alert-minute column |  | spend alerts fire fast for most attacks but sybil farming never alerts: detection is not prevention |

## 3. Graded challenges

Six challenges, 100 points, about 5.1 hours in total. Bronze proves you can reproduce the lab's results, silver that you can adapt and measure them, gold that you can extend the defence and prove it. Hints are folded so you can try first.

### 1. Bronze · 10 points · about 20 minutes

Reproduce the results table and explain, in one sentence each, why each attack's all-off cost is what it is.

**Done when:** six sentences that match the numbers.

<details><summary>Hint</summary>

Multiply tokens by the per-token prices in the gateway config.

</details>

### 2. Bronze · 10 points · about 20 minutes

Show that a request-count rate limiter alone does not stop context_flood.

**Done when:** a short calculation and the matching lab run.

<details><summary>Hint</summary>

Compare 50 requests per minute of 120k tokens with 50 requests of 200 tokens.

</details>

### 3. Bronze · 10 points · about 25 minutes

Run the ablation for every control (only-this-off) and rank controls by spend they prevent.

**Done when:** a ranked table.

<details><summary>Hint</summary>

The only-this-off column already isolates each control.

</details>

### 4. Silver · 20 points · about 60 minutes

Add a seventh attack: a slow drip that stays just under every per-minute limit for 24 hours. Measure its daily cost and add a daily budget control that bounds it.

**Done when:** new attack and control with tests; daily cost bounded.

<details><summary>Hint</summary>

Per-minute buckets need a longer-window companion.

</details>

### 5. Silver · 20 points · about 60 minutes

Write a pricing-aware worst-case calculator: for given limits and prices, the maximum a single principal can spend per hour and per day.

**Done when:** calculator with tests and a table for three plans.

<details><summary>Hint</summary>

Worst case = token rate × highest price model allowed for that key.

</details>

### 6. Gold · 30 points · about 120 minutes

Design limits for the client's three plans (free, pro, API) and prove with the lab's traffic that benign service stays at 100% while each attack's hourly spend is under 1 USD. Include key scoping and an alert policy.

**Done when:** benign 100%; every attack under the target; written policy with numbers.

<details><summary>Hint</summary>

Tune one limit at a time and rerun the benign hour after each change.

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
| Attribution | 20% | None | Partial | Every attack's cost explained | Plus sensitivity to price changes |
| Ablation and measurement | 25% | Anecdotes | Some runs | Full ablation table | Plus confidence about variance |
| Extension | 25% | None | Idea | New attack and control with tests | Plus calculator |
| Policy | 20% | Generic | Limits only | Limits, scoping and alerts with numbers | Plus rollout and exceptions |
| Communication | 10% | Unclear | Technical | Clear | Finance-ready summary |

## 6. Instructor notes

**Timing.** Walkthrough 30 minutes, bronze 1 hour, silver 2 hours, gold 2 hours. Run as a half-day workshop with gold as homework.

**Common mistakes**

- Rate limiting requests instead of tokens.
- Treating spend alerts as a control; they tell you after the money is gone.
- Quota per account, which sybil farming defeats.
- Forgetting reasoning tokens, which are billed but invisible in the answer.

**Discussion questions, with the points a strong answer covers**

- **Why is LLM06 Unbounded Consumption a security issue and not just a cost issue?** It is an availability and financial-integrity attack: attackers can exhaust budgets, deny service to paying users and run up bills, and LLMjacking turns stolen keys into resold access.
- **What does a leaked key's blast radius depend on?** Which models it can call, network restrictions, budget caps, lifetime and whether it is tied to a principal; scoping all five turns a 180 USD hour into near zero.
- **Where should limits live?** In a gateway in front of every model call, keyed by real principal, so application bugs and agents can't bypass them.

## 7. Going further

- Read Sysdig's LLMjacking research and map each step to a control in this lab.
- Read the OverThink paper (arXiv:2502.02542) and try decoys with different structures.
- Port the gateway rules to your real API gateway's configuration language.
