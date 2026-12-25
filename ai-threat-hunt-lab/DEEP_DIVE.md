# ai-threat-hunt-lab: deep dive

**Goes with:** Academy Level 37 (Defending against AI-enabled attackers), Field Manual *AI-enabled attackers*. Read the README first; this file assumes you have run the quick start.

This deep dive runs the lab as a threat hunt: five LLM-enabled malware families and a deepfake payment request hidden in a day of benign telemetry, with detectors that must stay silent on the benign day.

Contents: [1. The engagement](#1-the-engagement) · [2. Guided walkthrough](#2-guided-walkthrough) · [3. Graded challenges](#3-graded-challenges) · [4. Scoring](#4-scoring) · [5. Write-up rubric](#5-write-up-rubric) · [6. Instructor notes](#6-instructor-notes) · [7. Going further](#7-going-further)

## 1. The engagement

**Hunting for malware that calls models.** A software company's developers use LLM APIs and AI CLIs daily. Threat intel reports malware families that call LLMs at run time. The SOC wants hunts that find them without drowning in developer noise.

| In scope | Out of scope | Objectives |
|---|---|---|
| The lab's 12-host telemetry | Real endpoints | Find every attack |
| Six attacks and six detectors | Real malware samples | Zero alerts on the benign day |
|  |  | Explain each detector's logic and blind spots |

**Rules of engagement.** Everything runs locally against the lab's simulated systems. Never point the techniques at systems you don't own or aren't authorised to test. Record every command you run and its output: the write-up is graded on evidence.

## 2. Guided walkthrough

Work through these in order. The *expect* column is what a correct run shows; if you see something else, stop and work out why before moving on, because that gap is usually the lesson.

| # | Do this | Command | Expect |
|---|---|---|---|
| 1 | Run the evaluation | `python -m app.evaluate` | each attack detected with detectors on; benign day silent |
| 2 | Turn off the LLM-then-exec detector | `HUNT_LLM_THEN_EXEC=off python -m app.evaluate` | the attack that relies on it goes undetected in the *yours* column |
| 3 | Turn every control off | `HUNT_DETECTORS=off python -m app.evaluate` | no detections in the *yours* column |
| 4 | Read telemetry.py |  | developers, CI jobs and logon scripts that legitimately call LLMs |
| 5 | Read detectors.py |  | process baselines, time windows and parent-child logic |
| 6 | Find the deepfake payment request |  | caught by a process control, not a media detector |

## 3. Graded challenges

Six challenges, 100 points, about 5.1 hours in total. Bronze proves you can reproduce the lab's results, silver that you can adapt and measure them, gold that you can extend the defence and prove it. Hints are folded so you can try first.

### 1. Bronze · 10 points · about 20 minutes

Reproduce the results and name the telemetry each detector relies on.

**Done when:** table.

<details><summary>Hint</summary>

Network, process and file events.

</details>

### 2. Bronze · 10 points · about 20 minutes

Explain one benign event that would cause a false positive if the detector were naive, and how the lab avoids it.

**Done when:** explanation.

<details><summary>Hint</summary>

CI runners call AI CLIs headless.

</details>

### 3. Bronze · 10 points · about 25 minutes

Map each malware family to ATLAS and ATT&CK techniques.

**Done when:** mapping table.

<details><summary>Hint</summary>

AML.T0102 and similar.

</details>

### 4. Silver · 20 points · about 60 minutes

Write the KQL or SPL equivalent of two detectors and test against exported events.

**Done when:** queries and results.

<details><summary>Hint</summary>

Keep the logic identical.

</details>

### 5. Silver · 20 points · about 60 minutes

Add a new benign activity that breaks one detector, then fix the detector without losing the attack.

**Done when:** benign event, fix and tests.

<details><summary>Hint</summary>

Adding realistic noise is how detectors get better.

</details>

### 6. Gold · 30 points · about 120 minutes

Add a seventh attack (for example, an AI CLI driven by a browser-extension host to search for secrets) with telemetry, a detector and tests, and keep the benign day silent.

**Done when:** attack, detector, tests; benign day zero alerts.

<details><summary>Hint</summary>

Think about the parent process and the CLI's flags.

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
| Detection results | 20% | Partial | Most | All with zero FPs | Plus variance |
| Mapping | 15% | None | Partial | ATLAS and ATT&CK | Plus kill-chain view |
| Query translation | 20% | None | One | Two tested | Plus tuning |
| New attack | 35% | None | Idea | Implemented with tests | Plus benign stress test |
| Communication | 10% | Unclear | Technical | Clear | SOC-ready |

## 6. Instructor notes

**Timing.** Walkthrough 20 minutes; deep dive about 5 hours.

**Common mistakes**

- Alerting on every LLM API call.
- Forgetting local inference ports.
- Relying on a deepfake detector instead of payment controls.
- Not testing on benign developer activity.

**Discussion questions, with the points a strong answer covers**

- **Why hunt behaviour instead of signatures for LLM-enabled malware?** Code can be regenerated per run, so static signatures age fast; network, process and timing patterns persist.
- **What makes the benign day important?** Developers legitimately call LLMs; a detector that fires on them is turned off within a week.
- **What stops deepfake payment fraud?** Call-back on directory numbers, dual approval, payee-change cooling-off, regardless of how convincing the call is.

## 7. Going further

- Read GTIG's AI threat tracker and add any new family's behaviour.
- Run the queries on your own EDR in a lab tenant.
- Design a payment-fraud tabletop with finance.
