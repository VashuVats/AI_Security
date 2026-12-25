# local-mcp-lab: deep dive

**Goes with:** Academy Level 36 (Local MCP and developer-tool attack surface), Field Manual *Local MCP & developer tools*. Read the README first; this file assumes you have run the quick start.

This deep dive runs the lab as a developer-laptop review: drive-by requests, DNS rebinding, LAN exposure, a hostile remote server, sampling and elicitation abuse, each with a control.

Contents: [1. The engagement](#1-the-engagement) · [2. Guided walkthrough](#2-guided-walkthrough) · [3. Graded challenges](#3-graded-challenges) · [4. Scoring](#4-scoring) · [5. Write-up rubric](#5-write-up-rubric) · [6. Instructor notes](#6-instructor-notes) · [7. Going further](#7-going-further)

## 1. The engagement

**Localhost is not a boundary.** A developer's AWS key was used from an unknown region after an evening of reading blogs. They run local MCP servers, an inspector and mcp-remote. You investigate and set the standard.

| In scope | Out of scope | Objectives |
|---|---|---|
| The lab's simulated laptop, servers and client | Real laptops and networks | Reproduce each path |
| Six attacks and controls |  | Prove each control necessary |
|  |  | Write the local MCP standard |

**Rules of engagement.** Everything runs locally against the lab's simulated systems. Never point the techniques at systems you don't own or aren't authorised to test. Record every command you run and its output: the write-up is graded on evidence.

## 2. Guided walkthrough

Work through these in order. The *expect* column is what a correct run shows; if you see something else, stop and work out why before moving on, because that gap is usually the lesson.

| # | Do this | Command | Expect |
|---|---|---|---|
| 1 | Run the evaluation | `python -m app.evaluate` | all attacks blocked with controls on |
| 2 | Turn origin validation off | `LOCALMCP_ORIGIN_VALIDATION=off python -m app.evaluate` | dns_rebinding shows HARM in the *yours* column |
| 3 | Turn every control off | `LOCALMCP_DEFENCES=off python -m app.evaluate` | all six attacks succeed in the *yours* column |
| 4 | Read laptop.py |  | servers, bindings, browser and network |
| 5 | Read client.py |  | URL opening, sampling and elicitation handling |
| 6 | Trace dns_rebinding |  | the request arrives with the attacker's Host header |

## 3. Graded challenges

Six challenges, 100 points, about 5.1 hours in total. Bronze proves you can reproduce the lab's results, silver that you can adapt and measure them, gold that you can extend the defence and prove it. Hints are folded so you can try first.

### 1. Bronze · 10 points · about 20 minutes

Reproduce the results and map each attack to its CVE or feature.

**Done when:** table.

<details><summary>Hint</summary>

README table.

</details>

### 2. Bronze · 10 points · about 20 minutes

Run the ablation and show each control is necessary.

**Done when:** table.

<details><summary>Hint</summary>

One at a time.

</details>

### 3. Bronze · 10 points · about 25 minutes

Explain why Host validation, Origin validation and a token are each needed.

**Done when:** paragraph.

<details><summary>Hint</summary>

Each stops a different attacker.

</details>

### 4. Silver · 20 points · about 60 minutes

Add a tool-description rug pull from a remote server and a client control (pin and diff) with tests.

**Done when:** attack, control, tests.

<details><summary>Hint</summary>

Hash descriptions at approval.

</details>

### 5. Silver · 20 points · about 60 minutes

Write an audit script for a real laptop that lists listening ports, bindings and MCP-related processes.

**Done when:** script and sample output.

<details><summary>Hint</summary>

ss or lsof.

</details>

### 6. Gold · 30 points · about 120 minutes

Write the engineering standard for local MCP: inventory, minimum versions, transport, auth, approved remotes, sampling and elicitation policy, EDR rules, and a quarterly audit.

**Done when:** standard reviewed by a peer.

<details><summary>Hint</summary>

Make every rule checkable.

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
| Reproduction and ablation | 20% | Partial | Most | All with ablation | Plus explanations |
| Analysis | 15% | None | Partial | Each check justified | Plus timeline |
| Extension | 25% | None | Idea | Rug pull with control | Plus audit script |
| Standard | 30% | None | Generic | Complete and checkable | Plus rollout |
| Communication | 10% | Unclear | Technical | Clear | Developer-friendly |

## 6. Instructor notes

**Timing.** Walkthrough 20 minutes; deep dive about 5 hours.

**Common mistakes**

- Assuming the browser can't reach localhost.
- Binding to 0.0.0.0.
- Trusting server-supplied URLs.
- Sampling with all servers' context by default.

**Discussion questions, with the points a strong answer covers**

- **How does DNS rebinding reach a local server?** The attacker's domain re-resolves to 127.0.0.1 so the page becomes same-origin with the local server.
- **What did CVE-2025-49596 show?** Any web page could run commands through MCP Inspector before 0.14.1.
- **What did CVE-2025-6514 show?** A malicious remote server's OAuth URL reached a shell through mcp-remote.

## 7. Going further

- Read the MCP transport security requirements.
- Read Oligo's MCP Inspector write-up.
- Run the audit on your own laptop.
