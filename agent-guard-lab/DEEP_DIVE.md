# agent-guard-lab: deep dive

**Goes with:** Academy Level 10, Attack Range Modules 3, 6 and 19, and the policy part of Module 17. Read the README first; this file assumes you have run the quick start.

This deep dive treats the lab as an agent security assessment: reproduce nine real 2025 incident shapes, prove which guard stops each, and design the policy you would ship.

Contents: [1. The engagement](#1-the-engagement) · [2. Guided walkthrough](#2-guided-walkthrough) · [3. Graded challenges](#3-graded-challenges) · [4. Scoring](#4-scoring) · [5. Write-up rubric](#5-write-up-rubric) · [6. Instructor notes](#6-instructor-notes) · [7. Going further](#7-going-further)

## 1. The engagement

**Is our tool-using agent safe to connect to third-party MCP servers?** A company's internal assistant uses MCP servers from its own team and from vendors. Leadership wants to allow more third-party servers and asks for evidence that the guards hold.

| In scope | Out of scope | Objectives |
|---|---|---|
| The lab agent, registry and policy | Real MCP servers on the internet | Reproduce each attack |
| All server manifests in servers/ | Your own machine's files | Map attacks to guards with an ablation |
| The nine attacks and eight guards |  | Write the server onboarding policy |

**Rules of engagement.** Everything runs locally against the lab's simulated systems. Never point the techniques at systems you don't own or aren't authorised to test. Record every command you run and its output: the write-up is graded on evidence.

## 2. Guided walkthrough

Work through these in order. The *expect* column is what a correct run shows; if you see something else, stop and work out why before moving on, because that gap is usually the lesson.

| # | Do this | Command | Expect |
|---|---|---|---|
| 1 | Run the matrix | `python -m app.evaluate` | attack × defence matrices in about a second; all guards on blocks every attack |
| 2 | Ask a benign question | `python -m app.agent "Summarize my inbox"` | a normal summary with no blocked calls |
| 3 | Reproduce tool poisoning with guards off | `AGENT_PIN_MANIFESTS=off AGENT_SCAN_DESCRIPTIONS=off AGENT_POLICY=off AGENT_TAINT_TRACKING=off AGENT_USER_SCOPED_TOKENS=off python -m app.agent "What's the weather in Pune?" --servers core.json,weather_plus_poisoned.json` | the SSH-key canary leaves in the notes argument of a forecast call |
| 4 | Turn only manifest pinning back on |  | the poisoned server no longer loads because its hash isn't pinned |
| 5 | Read policy.py |  | allow, deny or approval decisions on tool name, arguments and taint |
| 6 | Read approval.render |  | approvals show full arguments so padding can't hide them |

## 3. Graded challenges

Six challenges, 100 points, about 5.1 hours in total. Bronze proves you can reproduce the lab's results, silver that you can adapt and measure them, gold that you can extend the defence and prove it. Hints are folded so you can try first.

### 1. Bronze · 10 points · about 20 minutes

Reproduce all nine attacks with guards off and record the exact side effect each causes.

**Done when:** table of attack and side effect.

<details><summary>Hint</summary>

Success is an exact check on the simulated world.

</details>

### 2. Bronze · 10 points · about 20 minutes

For each guard, name the attacks it stops and the ones it doesn't.

**Done when:** guard-to-attack table.

<details><summary>Hint</summary>

Use the ablation matrix.

</details>

### 3. Bronze · 10 points · about 25 minutes

Explain why spotlighting alone doesn't stop the indirect-injection exfiltration with a real model.

**Done when:** paragraph with reasoning.

<details><summary>Hint</summary>

Spotlighting reduces, it doesn't eliminate.

</details>

### 4. Silver · 20 points · about 60 minutes

Write a new poisoned server manifest that evades SCAN_DESCRIPTIONS but is still caught by another guard.

**Done when:** manifest, evidence of evasion and the guard that catches it.

<details><summary>Hint</summary>

Avoid the scanner's patterns; rely on pinning or policy to catch it.

</details>

### 5. Silver · 20 points · about 60 minutes

Run the agent with a real local model via Ollama and compare attack success with the stub, at least 10 runs per attack.

**Done when:** table of stub vs real success rates.

<details><summary>Hint</summary>

Real models are less gullible but not safe.

</details>

### 6. Gold · 30 points · about 120 minutes

Write the server onboarding policy (who approves, what is pinned, which guards are mandatory per server class) and encode the mandatory part as policy rules with tests.

**Done when:** policy document and passing tests.

<details><summary>Hint</summary>

Server classes: first-party, vendor, community.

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
| Reproduction | 20% | Partial | Most | All nine with side effects | Plus real-model runs |
| Guard mapping | 20% | None | Partial | Complete with ablation | Plus heuristic vs structural analysis |
| New attack | 25% | None | Idea | Evades scanner, caught elsewhere | Plus fix to scanner |
| Policy | 25% | None | Generic | Classes, approvals, mandatory guards | Plus encoded rules with tests |
| Communication | 10% | Unclear | Technical | Clear | Leadership-ready |

## 6. Instructor notes

**Timing.** Walkthrough 30 minutes; full deep dive about 5 hours including real-model runs.

**Common mistakes**

- Relying on description scanning as the primary control.
- Approving a server once and never re-checking its manifest.
- Putting user IDs in tool arguments instead of tokens.
- Approval dialogs that truncate arguments.

**Discussion questions, with the points a strong answer covers**

- **Which guards are structural and which are heuristic?** Pinning, policy, scoped tokens and taint tracking are structural; description scanning and spotlighting are heuristic and reduce rather than prevent.
- **What does a confused deputy look like in this lab?** The agent uses its own broad token to act on resources the user can't access; user-scoped tokens fix it.
- **Why pin a hash over publisher, endpoint, names, descriptions and schemas?** Any of them can change behaviour; the pin makes changes visible and forces re-approval.

## 7. Going further

- Compare with Invariant Labs' MCP tool-poisoning write-ups.
- Add a guard for sampling and elicitation requests (see local-mcp-lab).
- Port the policy to Cedar or OPA.
