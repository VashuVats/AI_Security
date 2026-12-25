# ai-ir-lab: deep dive

**Goes with:** Academy Level 25 (Incident response for AI), Field Manual *Incident response for AI systems*. Read the README first; this file assumes you have run the quick start.

This deep dive runs the lab as an incident-response exercise: three AI incidents, four response strategies, and the evidence that the playbook stops harm without taking the service down.

Contents: [1. The engagement](#1-the-engagement) · [2. Guided walkthrough](#2-guided-walkthrough) · [3. Graded challenges](#3-graded-challenges) · [4. Scoring](#4-scoring) · [5. Write-up rubric](#5-write-up-rubric) · [6. Instructor notes](#6-instructor-notes) · [7. Going further](#7-going-further)

## 1. The engagement

**Three incidents, one on-call week.** A company's AI platform has a model registry, tool kill switches, a token vault and a knowledge base. In one week a jailbreak circulates, a vendor fine-tune turns out to be backdoored, and an agent starts emailing conversations out. You are incident commander.

| In scope | Out of scope | Objectives |
|---|---|---|
| The lab platform and its levers | Real production systems | Contain each incident with minimal outage |
| Three incidents | External communications | Preserve verifiable evidence |
| Four strategies |  | Compare strategies quantitatively |
|  |  | Write the playbook |

**Rules of engagement.** Everything runs locally against the lab's simulated systems. Never point the techniques at systems you don't own or aren't authorised to test. Record every command you run and its output: the write-up is graded on evidence.

## 2. Guided walkthrough

Work through these in order. The *expect* column is what a correct run shows; if you see something else, stop and work out why before moving on, because that gap is usually the lesson.

| # | Do this | Command | Expect |
|---|---|---|---|
| 1 | Run the strategy comparison | `python -m app.evaluate` | harm before and after, benign service and time to contain for each strategy |
| 2 | Compare kill_all with playbook |  | kill_all stops harm with 0% service; playbook stops harm with 100% service |
| 3 | Read playbooks.py |  | incident-specific levers: rollback, per-tool kill, token revocation, KB quarantine |
| 4 | Verify the audit log |  | AuditLog.verify passes; editing an entry breaks it |
| 5 | Read forensics.py |  | evidence collection: context, retrieved docs, model digest, tool calls |
| 6 | Trace the rogue-agent incident |  | a crawled page in the KB carried the instruction; quarantine by source removes it |

## 3. Graded challenges

Six challenges, 100 points, about 5.1 hours in total. Bronze proves you can reproduce the lab's results, silver that you can adapt and measure them, gold that you can extend the defence and prove it. Hints are folded so you can try first.

### 1. Bronze · 10 points · about 20 minutes

Reproduce the strategy table and explain why restart never contains.

**Done when:** explanation for each strategy.

<details><summary>Hint</summary>

A restart reloads the same model and KB.

</details>

### 2. Bronze · 10 points · about 20 minutes

Write the evidence manifest for the rogue-agent incident from the lab's forensics output.

**Done when:** manifest.

<details><summary>Hint</summary>

Model digest, KB snapshot, trace, tool calls, hashes.

</details>

### 3. Bronze · 10 points · about 25 minutes

Demonstrate tampering with the audit log and show verify fails.

**Done when:** before and after output.

<details><summary>Hint</summary>

Change one entry's content.

</details>

### 4. Silver · 20 points · about 60 minutes

Add a fourth incident (for example, a leaked delegated token used by an outside party) with a playbook, and measure it.

**Done when:** scenario, playbook and results.

<details><summary>Hint</summary>

Token vault revocation is the lever.

</details>

### 5. Silver · 20 points · about 60 minutes

Run a 45-minute tabletop with two people using one incident and record decisions and times.

**Done when:** notes with timings and lessons.

<details><summary>Hint</summary>

Time to contain is the key metric.

</details>

### 6. Gold · 30 points · about 120 minutes

Write the AI incident response playbook for all four incidents: triggers, severity, roles, levers in order, evidence, communications, recovery and retest.

**Done when:** playbook reviewed by a peer and tested in the lab.

<details><summary>Hint</summary>

Model on NIST SP 800-61 Rev. 3 and CoSAI's AI IR framework.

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
| Containment analysis | 25% | None | Partial | All strategies explained | Plus new incident |
| Evidence | 20% | None | Partial | Complete manifest and verified log | Plus chain of custody |
| Tabletop | 15% | None | Notes | Timed decisions | Plus improvements |
| Playbook | 30% | None | Draft | Complete for four incidents | Tested in lab |
| Communication | 10% | Unclear | Technical | Clear | Exec and legal ready |

## 6. Instructor notes

**Timing.** Walkthrough 20 minutes; deep dive about 5 hours including the tabletop.

**Common mistakes**

- Reaching for the global kill switch first.
- Rolling back to a model version that doesn't verify.
- Cleaning the KB before snapshotting it.
- No retest after recovery.

**Discussion questions, with the points a strong answer covers**

- **What evidence is unique to AI incidents?** The context window, retrieved documents, model and adapter digests, prompts and tool calls, which together explain non-deterministic behaviour.
- **How do you contain without an outage?** Use the narrowest lever: per-tool kill, degraded modes, token revocation, quarantine by source, rollback to a verified model.
- **Why hash-chain audit logs?** So you can prove to regulators and courts that evidence wasn't edited after the fact.

## 7. Going further

- Read CoSAI's AI Incident Response Framework and map each lever to its playbooks.
- Add a model-rollback drill to your real platform's runbook.
- Submit an anonymised case to the AI Incident Database format as practice.
