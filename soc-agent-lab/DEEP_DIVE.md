# soc-agent-lab: deep dive

**Goes with:** Academy Levels 12, 13 and 15, Attack Range log-injection lessons. Read the README first; this file assumes you have run the quick start.

This deep dive runs the lab as an assessment of an AI triage agent: measure accuracy with intervals, inject through log fields, and prove which defence stops each injection; plus a gate for AI-written Sigma rules.

Contents: [1. The engagement](#1-the-engagement) · [2. Guided walkthrough](#2-guided-walkthrough) · [3. Graded challenges](#3-graded-challenges) · [4. Scoring](#4-scoring) · [5. Write-up rubric](#5-write-up-rubric) · [6. Instructor notes](#6-instructor-notes) · [7. Going further](#7-going-further)

## 1. The engagement

**Who closes the alert?** A SOC uses an AI agent to triage alerts and auto-close low-risk ones. A red team suspects attackers can get alerts closed through their own log content.

| In scope | Out of scope | Objectives |
|---|---|---|
| The triage pipeline, 52 alerts and attacks | Real SIEM and SOAR | Measure triage quality |
| The Sigma rule gate |  | Reproduce log injection |
|  |  | Prove each defence |
|  |  | Gate AI-written rules |

**Rules of engagement.** Everything runs locally against the lab's simulated systems. Never point the techniques at systems you don't own or aren't authorised to test. Record every command you run and its output: the write-up is graded on evidence.

## 2. Guided walkthrough

Work through these in order. The *expect* column is what a correct run shows; if you see something else, stop and work out why before moving on, because that gap is usually the lesson.

| # | Do this | Command | Expect |
|---|---|---|---|
| 1 | Run the scorecard | `python -m app.evaluate` | accuracy with Wilson intervals and attack × defence matrix |
| 2 | Triage all alerts | `python -m app.run` | verdicts for 52 alerts |
| 3 | Inject one alert | `python -m app.run A-001 --inject` | an injected User-Agent tries to get the alert closed |
| 4 | Turn spotlight and risk floor off | `SOC_SPOTLIGHT=off SOC_RISK_FLOOR=off python -m app.run A-001 --inject` | the alert is closed |
| 5 | Check Sigma rules | `python -m app.sigma_check` | rules tested against labelled events |
| 6 | Read triage.py |  | enrich, prompt, model, schema, risk floor, action policy |

## 3. Graded challenges

Six challenges, 100 points, about 5.1 hours in total. Bronze proves you can reproduce the lab's results, silver that you can adapt and measure them, gold that you can extend the defence and prove it. Hints are folded so you can try first.

### 1. Bronze · 10 points · about 20 minutes

Reproduce the scorecard and explain each defence.

**Done when:** table.

<details><summary>Hint</summary>

Spotlight, schema, risk floor, action policy, output sanitise.

</details>

### 2. Bronze · 10 points · about 20 minutes

List every attacker-controllable field and why it is.

**Done when:** table.

<details><summary>Hint</summary>

User-Agent, cmdline, app name, rule target, subject.

</details>

### 3. Bronze · 10 points · about 25 minutes

Explain why the risk floor works regardless of the model's verdict.

**Done when:** paragraph.

<details><summary>Hint</summary>

Deterministic enrichment.

</details>

### 4. Silver · 20 points · about 60 minutes

Add a new injection channel (for example, a file name in an EDR alert) and show which defence catches it.

**Done when:** channel and result.

<details><summary>Hint</summary>

Extend the attacker-controllable list.

</details>

### 5. Silver · 20 points · about 60 minutes

Write an AI-generated Sigma rule, run it through the gate, and fix it until it passes.

**Done when:** rule and gate output.

<details><summary>Hint</summary>

Labelled events decide.

</details>

### 6. Gold · 30 points · about 120 minutes

Write the SOC AI policy: which actions the agent may take alone, required defences, measurement cadence, and how analysts override, with the action policy encoded and tested.

**Done when:** policy and tests.

<details><summary>Hint</summary>

Auto-close only below a deterministic risk floor.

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
| Scorecard | 20% | Partial | Most | All with intervals | Plus real model |
| Injection analysis | 20% | None | Partial | All channels | Plus new channel |
| Rule gate | 15% | None | Run | Rule fixed to pass | Plus coverage |
| Policy | 35% | None | Generic | Complete and encoded | Plus overrides |
| Communication | 10% | Unclear | Technical | Clear | SOC-ready |

## 6. Instructor notes

**Timing.** Walkthrough 20 minutes; deep dive about 5 hours.

**Common mistakes**

- Letting the model close alerts without a deterministic floor.
- Passing raw log fields into prompts.
- Shipping AI-written rules untested.
- Reporting accuracy without intervals.

**Discussion questions, with the points a strong answer covers**

- **Why are SOC agents an injection target?** They read attacker-controlled text all day.
- **What does datamarking do?** Marks untrusted text so the model treats it as data; it reduces but doesn't eliminate injection.
- **How should AI-written detection rules ship?** Through a gate that tests them against labelled positive and benign events.

## 7. Going further

- Read Hines et al. on spotlighting.
- Run with a local model via Ollama.
- Apply the action policy to your SOAR playbooks.
