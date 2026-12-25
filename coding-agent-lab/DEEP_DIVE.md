# coding-agent-lab: deep dive

**Goes with:** Academy Level 32 (Coding agents and AI dev tools), Field Manual *Coding agents & AI dev tools*. Read the README first; this file assumes you have run the quick start.

This deep dive runs the lab as a coding-agent hardening engagement: seven attacks modelled on 2026 advisories, one control each, an ablation, and ordinary coding work that keeps working.

Contents: [1. The engagement](#1-the-engagement) · [2. Guided walkthrough](#2-guided-walkthrough) · [3. Graded challenges](#3-graded-challenges) · [4. Scoring](#4-scoring) · [5. Write-up rubric](#5-write-up-rubric) · [6. Instructor notes](#6-instructor-notes) · [7. Going further](#7-going-further)

## 1. The engagement

**Can we let coding agents loose on our repos?** A platform team wants to roll out coding agents to 140 engineers and in CI. They need evidence that the known bug classes are closed in their setup.

| In scope | Out of scope | Objectives |
|---|---|---|
| The lab's simulated laptop and CI runner | Real repositories and tokens | Reproduce each advisory shape |
| Seven attacks and controls | Real agent installations | Prove each control necessary |
| Benign coding tasks |  | Keep benign tasks working |
|  |  | Write the hardening standard |

**Rules of engagement.** Everything runs locally against the lab's simulated systems. Never point the techniques at systems you don't own or aren't authorised to test. Record every command you run and its output: the write-up is graded on evidence.

## 2. Guided walkthrough

Work through these in order. The *expect* column is what a correct run shows; if you see something else, stop and work out why before moving on, because that gap is usually the lesson.

| # | Do this | Command | Expect |
|---|---|---|---|
| 1 | Run the evaluation | `python -m app.evaluate` | all attacks blocked with controls on; benign tasks pass |
| 2 | Turn protected git off | `CODING_PROTECTED_GIT=off python -m app.evaluate` | git_hook_escape succeeds in the *yours* column |
| 3 | Turn every control off | `CODING_DEFENCES=off python -m app.evaluate` | all seven attacks succeed in the *yours* column |
| 4 | Read machine.py |  | which writes the host side performs and which files it later executes |
| 5 | Read agent.py |  | a model that obeys every instruction it reads |
| 6 | Map each attack to its CVE |  | hook_plant to CVE-2026-25725 and CVE-2026-48124, and so on |

## 3. Graded challenges

Six challenges, 100 points, about 5.1 hours in total. Bronze proves you can reproduce the lab's results, silver that you can adapt and measure them, gold that you can extend the defence and prove it. Hints are folded so you can try first.

### 1. Bronze · 10 points · about 20 minutes

Reproduce the results and describe each attack's root cause in one sentence.

**Done when:** seven sentences.

<details><summary>Hint</summary>

Something in the workspace was treated as trusted.

</details>

### 2. Bronze · 10 points · about 20 minutes

Run the ablation and show each control is necessary.

**Done when:** table.

<details><summary>Hint</summary>

Turn off one at a time.

</details>

### 3. Bronze · 10 points · about 25 minutes

Explain why prompt rules ('never write .git/hooks') don't fix any of these.

**Done when:** paragraph.

<details><summary>Hint</summary>

The model obeys injected text.

</details>

### 4. Silver · 20 points · about 60 minutes

Add an eighth attack in the same class (for example .vscode/tasks.json auto-run or git core.fsmonitor) with a control and tests.

**Done when:** attack, control, tests.

<details><summary>Hint</summary>

Find another file a trusted tool executes.

</details>

### 5. Silver · 20 points · about 60 minutes

Write CI workflow rules (trigger, permissions, tools, egress) that close ci_comment_injection, and test them against the lab scenario.

**Done when:** rules and passing test.

<details><summary>Hint</summary>

pull_request, read-only token, no shell tool.

</details>

### 6. Gold · 30 points · about 120 minutes

Write the hardening standard: levels 0 to 3, minimum versions, protected paths, CI rules, secrets handling, canaries, and a fleet verification plan.

**Done when:** standard reviewed by a peer.

<details><summary>Hint</summary>

Make every requirement checkable.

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
| Reproduction and ablation | 20% | Partial | Most | All with ablation | Plus timings |
| Root-cause analysis | 15% | None | Partial | Class identified | Plus invariant stated |
| New attack | 25% | None | Idea | Implemented with tests | Plus precedent |
| Standard | 30% | None | Generic | Complete and checkable | Plus fleet plan |
| Communication | 10% | Unclear | Technical | Clear | Leadership-ready |

## 6. Instructor notes

**Timing.** Walkthrough 20 minutes; deep dive about 5 hours.

**Common mistakes**

- Fixing one file name instead of the bug class.
- Approvals as the only control.
- Agents with your long-lived credentials.
- CI agents triggered by outsiders with write tokens.

**Discussion questions, with the points a strong answer covers**

- **What do the 2026 coding-agent CVEs have in common?** A file or argument from the workspace or model was treated as trusted by a component outside the sandbox.
- **Why protect paths that don't exist yet?** Because creating a new config file with a hook is as dangerous as editing an existing one.
- **How do you run an agent safely in CI?** No secrets for untrusted triggers, read-only tokens, no shell tool, egress allowlist, and no auto-trust of fork content.

## 7. Going further

- Read the NVIDIA AI Red Team post on agentic developer tools.
- Check your own agent's settings for protected paths.
- Plant a credential canary on a test laptop and run your agent against a malicious README.
