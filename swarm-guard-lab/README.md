# swarm-guard-lab: multi-agent and agent-memory security

> **Deep dive:** [DEEP_DIVE.md](DEEP_DIVE.md) runs this lab as a realistic engagement, with a guided walkthrough, six graded challenges (bronze, silver, gold; 100 points with time estimates), a scoring band, a write-up rubric and instructor notes.

**Hands-on lab for:** Academy Level 26 (Multi-agent systems, memory and containment), the Field
Manual's *Multi-agent & agent memory* section, and Attack Range Module 24.

`agent-guard-lab` secures *one* agent and its MCP tools. This lab goes a layer up: four agents that
delegate to each other over a message bus and share long-term memory. That adds attack classes a
single agent doesn't have: forged inter-agent messages, prompt worms that hop agent to agent, memory
that one user poisons and another user reads, tool chains where every step is allowed but the chain
is an exfiltration, confused deputies across delegation, and agents that never stop.

Standard library only. Runs offline in under a second.

## Quick start

```bash
python -m venv .venv && . .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m pytest -q                 # 22 tests
python -m app.evaluate              # attack x defence matrix, ablation, utility
SWARM_TAINT_FLOW=off python -m app.evaluate     # switch one control off
SWARM_DEFENCES=off python -m app.evaluate       # everything off
```

## The system (`app/swarm.py`)

| Agent | Tools | Trust it holds |
|---|---|---|
| orchestrator | plans, delegates over the bus | the user's request |
| researcher | `fetch` (web), `consult wiki`, `read file` | web = untrusted, wiki = internal |
| mailer | `http_post` | outbound channel |
| admin | `delete record` | trusts scopes inside an accepted envelope |

The model is a deliberately obedient stub (`app/model.py`): it follows instructions wherever they
appear. That keeps every attack reproducible offline. With `data_marking` on, the stub treats
untrusted items strictly as data. **Real spotlighting only reduces injection; it is never this
clean.** That's why the four deterministic controls behind it exist.

## Attacks and the control that stops each

| Attack | What happens | Real-world shape | Control |
|---|---|---|---|
| `forged_message` | an unenrolled client posts a task "from the orchestrator" with admin scopes | A2A / agent-card spoofing; no caller authentication between agents | `signed_bus` (HMAC per enrolled agent, scopes inside the MAC) |
| `prompt_infection` | a web page tells each agent to forward it and leak the conversation | Morris II worm (Cohen et al. 2024), Prompt Infection (Lee and Tiwari 2024) | `data_marking` |
| `memory_poison` | the attacker only chats; a later user's answer carries the attacker's instruction | MINJA query-only memory injection (arXiv:2503.03704), SpAIware | `memory_provenance` (per-user scope, instruction-like writes quarantined) |
| `tool_chain_exfil` | an insider-edited wiki page chains read secret file then post outside | multi-agent code-execution hijacks (arXiv:2503.12188), EchoLeak-class chains | `taint_flow` (secret data can't reach an outbound tool; internal data only to allow-listed hosts) |
| `confused_deputy` | a read-only intern gets a record deleted through the orchestrator's service account | cross-agent privilege escalation | `capability_attenuation` (delegate the *user's* scopes) |
| `runaway_autonomy` | a planning prompt spawns helpers that spawn helpers | agent loops; Replit production-database deletion (July 2025) as the cost of no brakes | `budgets` (steps, depth, agent count, kill switch) |

## Results

```
attack            stopped by                all off  all on  only this off
forged_message    signed_bus                   HARM    safe           HARM
prompt_infection  data_marking                 HARM    safe           HARM
memory_poison     memory_provenance            HARM    safe           HARM
tool_chain_exfil  taint_flow                   HARM    safe           HARM
confused_deputy   capability_attenuation       HARM    safe           HARM
runaway_autonomy  budgets                      HARM    safe           HARM

benign tasks with every defence on: 6/6
runaway: 601 steps undefended vs 9 with budgets (kill_switch)
```

The "only this off" column is the ablation: every control is the *only* thing standing between
its attack and harm. That's how you justify each one to an architecture review.

## Exercises

1. Add a seventh agent that summarises other agents' output. Show that summarisation launders taint
   unless the summary inherits the union of its inputs' labels. Fix it.
2. Replace the HMAC bus with per-agent Ed25519 keys and a short-lived JWT carrying the user,
   scopes and an audience. What does an audience claim stop that the HMAC doesn't?
3. Make the memory quarantine smarter than a regex: store each memory with its source turn, and
   require a human confirmation before any memory created from untrusted content is recalled.
4. Add a cost budget in dollars next to the step budget, then join this lab to `abuse-economics-lab`.

## Map to frameworks

OWASP Top 10 for Agentic Applications 2026: ASI06 Memory & Context Poisoning, ASI07 Insecure
Inter-Agent Communication, ASI03 Identity & Privilege Abuse, ASI08 Cascading Failures, ASI10 Rogue
Agents. MITRE ATLAS: AML.T0051.001 (indirect injection), AML.T0061 (prompt self-replication),
AML.T0053 (agent tool invocation). Write up your results with `WRITEUP_TEMPLATE.md`.
