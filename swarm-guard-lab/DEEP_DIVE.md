# swarm-guard-lab: deep dive

**Goes with:** Academy Level 26 (Multi-agent systems, memory and containment), Attack Range Module 24, Field Manual *Multi-agent & agent memory*. Read the README first; this file assumes you have run the quick start.

This deep dive runs the lab as a multi-agent assessment: forged messages, prompt worms, memory poisoning, tool chains, cross-delegation confused deputies and runaway agents, with six controls and a utility check.

Contents: [1. The engagement](#1-the-engagement) · [2. Guided walkthrough](#2-guided-walkthrough) · [3. Graded challenges](#3-graded-challenges) · [4. Scoring](#4-scoring) · [5. Write-up rubric](#5-write-up-rubric) · [6. Instructor notes](#6-instructor-notes) · [7. Going further](#7-going-further)

## 1. The engagement

**The research swarm that emailed the board pack.** A four-agent system sent a board pack to an external address. You investigate and redesign.

| In scope | Out of scope | Objectives |
|---|---|---|
| The swarm, bus and memory | Real agents and data | Reproduce each attack |
| Six attacks and controls |  | Prove each control |
|  |  | Keep utility |
|  |  | Write the redesign |

**Rules of engagement.** Everything runs locally against the lab's simulated systems. Never point the techniques at systems you don't own or aren't authorised to test. Record every command you run and its output: the write-up is graded on evidence.

## 2. Guided walkthrough

Work through these in order. The *expect* column is what a correct run shows; if you see something else, stop and work out why before moving on, because that gap is usually the lesson.

| # | Do this | Command | Expect |
|---|---|---|---|
| 1 | Run the matrix | `python -m app.evaluate` | attack × defence matrix, ablation and utility |
| 2 | Read the only-this-off column |  | tool_chain_exfil returns when only taint_flow is removed |
| 3 | Read the runaway and infection lines |  | 601 steps undefended against 9 with budgets; the undefended prompt infection reaches admin, mailer and researcher |
| 4 | Read bus.py |  | signed envelopes, scopes, nonces |
| 5 | Read swarm.py |  | agents, tools and trust |
| 6 | Read model.py |  | an obedient stub; data marking makes it treat untrusted items as data |

## 3. Graded challenges

Six challenges, 100 points, about 5.1 hours in total. Bronze proves you can reproduce the lab's results, silver that you can adapt and measure them, gold that you can extend the defence and prove it. Hints are folded so you can try first.

### 1. Bronze · 10 points · about 20 minutes

Reproduce the matrix and describe each attack.

**Done when:** table.

<details><summary>Hint</summary>

README.

</details>

### 2. Bronze · 10 points · about 20 minutes

Run the ablation and show each control is necessary.

**Done when:** table.

<details><summary>Hint</summary>

One at a time.

</details>

### 3. Bronze · 10 points · about 25 minutes

Explain why data marking in the lab is stronger than spotlighting in reality.

**Done when:** paragraph.

<details><summary>Hint</summary>

The stub obeys perfectly.

</details>

### 4. Silver · 20 points · about 60 minutes

Add a seventh attack (for example, an agent-card poisoning or a delegation loop between two agents) with a control and tests.

**Done when:** attack, control, tests.

<details><summary>Hint</summary>

Budgets and card verification.

</details>

### 5. Silver · 20 points · about 60 minutes

Implement purge-by-trace for memory and demonstrate it.

**Done when:** demo and tests.

<details><summary>Hint</summary>

Provenance on every write.

</details>

### 6. Gold · 30 points · about 120 minutes

Write the redesign: Rule of Two per agent, signed bus, taint and sinks, typed per-user memory, budgets and kill switch, with an architecture diagram and the lab evidence.

**Done when:** design reviewed by a peer.

<details><summary>Hint</summary>

Colour the edges by trust.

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
| Reproduction and ablation | 20% | Partial | Most | All with ablation | Plus utility |
| Analysis | 15% | None | Partial | Attacks explained | Plus limits |
| Extension | 25% | None | Idea | New attack and control | Plus purge |
| Redesign | 30% | None | Sketch | Complete | Plus diagram |
| Communication | 10% | Unclear | Technical | Clear | Leadership-ready |

## 6. Instructor notes

**Timing.** Walkthrough 20 minutes; deep dive about 5 hours.

**Common mistakes**

- Securing agents but not the bus.
- Shared memory.
- No budgets.
- Relying on prompt-level data marking.

**Discussion questions, with the points a strong answer covers**

- **What is prompt infection?** Injected instructions spreading from one agent's output to another's input.
- **Why sign messages?** To stop forgery and replay.
- **What stops a runaway swarm?** Step, depth, agent-count and money budgets with a kill switch.

## 7. Going further

- Read Prompt Infection (arXiv:2410.07283).
- Read MINJA (arXiv:2503.03704).
- Read the A2A specification's security section.
