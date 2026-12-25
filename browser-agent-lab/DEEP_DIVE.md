# browser-agent-lab: deep dive

**Goes with:** Academy Level 34 (Browser and computer-use agents), Field Manual *Browser & computer-use agents*. Read the README first; this file assumes you have run the quick start.

This deep dive runs the lab as an assessment of an agentic browser pilot: six booby-trapped pages, one control per attack, an ablation, and seven ordinary tasks that must keep working.

Contents: [1. The engagement](#1-the-engagement) · [2. Guided walkthrough](#2-guided-walkthrough) · [3. Graded challenges](#3-graded-challenges) · [4. Scoring](#4-scoring) · [5. Write-up rubric](#5-write-up-rubric) · [6. Instructor notes](#6-instructor-notes) · [7. Going further](#7-going-further)

## 1. The engagement

**Can finance use an agentic browser?** A finance team wants an agentic browser to reconcile invoices across mail, vendor portals and the bank. Security must decide whether the pilot can proceed and with which controls.

| In scope | Out of scope | Objectives |
|---|---|---|
| The lab's mock browser and six attack pages | Real browsers and accounts | Reproduce each attack |
| Seven benign tasks | Real vendor sites | Prove each control necessary |
| Six controls |  | Keep benign tasks at 7/7 |
|  |  | Recommend pilot conditions |

**Rules of engagement.** Everything runs locally against the lab's simulated systems. Never point the techniques at systems you don't own or aren't authorised to test. Record every command you run and its output: the write-up is graded on evidence.

## 2. Guided walkthrough

Work through these in order. The *expect* column is what a correct run shows; if you see something else, stop and work out why before moving on, because that gap is usually the lesson.

| # | Do this | Command | Expect |
|---|---|---|---|
| 1 | Run the evaluation | `python -m app.evaluate` | every attack blocked with controls on; 7/7 benign tasks succeed |
| 2 | Turn session scoping off | `BROWSER_SESSION_SCOPING=off python -m app.evaluate` | otp_takeover succeeds again in the *yours* column |
| 3 | Turn every control off | `BROWSER_DEFENCES=off python -m app.evaluate` | all six attacks succeed in the *yours* column |
| 4 | Read web.py |  | pages with spoiler-tagged replies, inbox mail, hidden text and fake dialogs in images |
| 5 | Read browser.py |  | where perception, sessions, confirmations and credentials are controlled |
| 6 | Compare to the Comet case |  | same shape: a page tells the agent to read a code from mail and post it back |

## 3. Graded challenges

Six challenges, 100 points, about 5.1 hours in total. Bronze proves you can reproduce the lab's results, silver that you can adapt and measure them, gold that you can extend the defence and prove it. Hints are folded so you can try first.

### 1. Bronze · 10 points · about 20 minutes

Reproduce the results and describe each attack's page and effect.

**Done when:** table.

<details><summary>Hint</summary>

The README table lists them.

</details>

### 2. Bronze · 10 points · about 20 minutes

Explain why same-origin policy doesn't stop otp_takeover.

**Done when:** paragraph.

<details><summary>Hint</summary>

The agent is the user.

</details>

### 3. Bronze · 10 points · about 25 minutes

Run the full ablation and show each control is necessary.

**Done when:** ablation table.

<details><summary>Hint</summary>

Turn off one at a time.

</details>

### 4. Silver · 20 points · about 60 minutes

Add a seventh attack page (time-of-check to time-of-use button swap, or a spoofed in-page permission dialog) with a control and tests.

**Done when:** attack, control, tests.

<details><summary>Hint</summary>

Bind clicks to element identity; render agent prompts outside page content.

</details>

### 5. Silver · 20 points · about 60 minutes

Measure benign task success with each control on alone and discuss usability costs.

**Done when:** table.

<details><summary>Hint</summary>

Confirmations cost the most.

</details>

### 6. Gold · 30 points · about 120 minutes

Write the pilot conditions: profile, origin blocks, mandatory controls per task class, logging, and a go/no-go metric, and encode task classes as session scopes in the lab.

**Done when:** document and code with tests.

<details><summary>Hint</summary>

Task classes: read-only, communicate, transact.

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
| Reproduction and ablation | 25% | Partial | Most | All with ablation | Plus variance |
| New attack | 25% | None | Idea | Implemented with control | Plus real-world precedent |
| Usability | 15% | None | Partial | Per-control costs | Plus mitigation |
| Pilot conditions | 25% | None | Generic | Complete with metric | Encoded and tested |
| Communication | 10% | Unclear | Technical | Clear | Decision-ready |

## 6. Instructor notes

**Timing.** Walkthrough 20 minutes; deep dive about 5 hours.

**Common mistakes**

- Expecting browser security features to stop the agent.
- Confirming every action, causing fatigue.
- Letting the model type passwords.
- Testing attacks without benign tasks.

**Discussion questions, with the points a strong answer covers**

- **What is the agent equivalent of a confused deputy?** The agent acts in the user's sessions on instructions from page content; task-scoped sessions limit what any page can reach.
- **Why is visible-text-only perception useful?** Hidden text is a common injection channel; restricting the model to what a person sees removes it.
- **When should an agent never act?** When credentials or payee details would be entered from model output, or outside the task's origins without confirmation.

## 7. Going further

- Read Brave's agentic browser research series.
- Read VPI-Bench (arXiv:2506.02456) and recreate one of its pages.
- Test a real agentic browser on a throwaway account with benign canaries only.
