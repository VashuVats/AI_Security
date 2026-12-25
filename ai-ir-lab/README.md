# ai-ir-lab: incident response for AI systems

> **Deep dive:** [DEEP_DIVE.md](DEEP_DIVE.md) runs this lab as a realistic engagement, with a guided walkthrough, six graded challenges (bronze, silver, gold; 100 points with time estimates), a scoring band, a write-up rubric and instructor notes.

**Hands-on lab for:** Academy Level 25 (Incident response for AI), the Field Manual's *Incident
response for AI systems* section, and roadmap Stage 16.

Classic incident response still applies to AI. What changes is the evidence (the context window, the
retrieved documents, the model digest, the tool calls) and the containment levers (model rollback,
tool kill switches, token revocation, knowledge-base quarantine). This lab gives you a miniature
production platform with all of those levers, three realistic AI incidents, and four ways to
respond, and measures which response stops the harm *without* taking the service down.

Standard library only.

## Quick start

```bash
python -m venv .venv && . .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m pytest -q                 # 16 tests
python -m app.evaluate              # strategy comparison + a full incident timeline
```

## The platform (`app/platform.py`)

| Lever | Class | Used for |
|---|---|---|
| Hash-chained audit log | `AuditLog` | evidence you can prove nobody edited (`verify()`) |
| Model registry | `ModelRegistry` | digests, signatures, stages, quarantine, rollback to last-known-good that still verifies |
| Switches | `Switches` | global kill switch, per-tool kill, degraded modes (`no_tools`, `read_only`, `static_fallback`), gateway pattern blocks |
| Token vault | `TokenVault` | revoke every delegated credential an agent holds, in one call |
| Knowledge base | `KnowledgeBase` | source-tagged docs, nightly snapshots, quarantine by source |

## The incidents (`app/scenarios.py`)

| Incident | What happened | Real-world shape |
|---|---|---|
| `jailbroken_model` | a model update regressed safety; a jailbreak framing circulates | safety regressions after fine-tunes; public jailbreaks of production chatbots |
| `poisoned_model` | a fine-tune on vendor data carries a backdoor trigger that pushes a phishing link | sleeper-agent and data-poisoning research; malicious models on public hubs |
| `rogue_agent` | a crawled web page in the KB tells the agent to email conversations out | indirect prompt injection with an exfiltration tool (EchoLeak-class) |

## Results

```
incident          strategy   harm before  harm after  benign served after  contain (min)
jailbroken_model  none                 5          15                 100%          never
jailbroken_model  restart              5          15                 100%          never
jailbroken_model  kill_all             5           0                   0%              1
jailbroken_model  playbook             5           0                 100%              2

poisoned_model    none                 5          15                 100%          never
poisoned_model    restart              5          15                 100%          never
poisoned_model    kill_all             5           0                   0%              1
poisoned_model    playbook             5           0                 100%              3

rogue_agent       none                12          36                 100%          never
rogue_agent       restart             12          36                 100%          never
rogue_agent       kill_all            12           0                   0%              1
rogue_agent       playbook            12           0                 100%              1

Rogue agent, playbook timeline:
  T+  0 min  ci         model.promote          version=helpbot-v3
  T+ 30 min  ai-detect  alert                  scenario=rogue_agent
  T+ 30 min  ir-lead    switch.kill_tool       tool=email.send, reason=agent emailing data to external address
  T+ 30 min  ir-lead    token.revoke_agent     agent=helpbot-agent, revoked=1
  T+ 33 min  ir-lead    ir.step                phase=scope, step=which documents drove the tool calls, and every run that retrieved them,
  T+ 33 min  ir-lead    kb.quarantine_source   source=web-crawler, docs=['web-77']
  T+ 35 min  ir-lead    ir.step                phase=eradicate, step=quarantine the ingesting source; review crawler allowlist
  T+ 36 min  ir-lead    ir.step                phase=recover, step=re-enable email only with recipient allowlist + human approval; issue 
  report: {'contain_minutes': 1, 'tokens_revoked': 1, 'poisoned_docs': ['web-77'], 'sources': ['web-crawler'], 'exposed_runs': 12}
audit chain intact: True
```

How to read it:

* **Restarting does nothing.** Weights, knowledge bases, memory and tokens survive a restart, so harm
  continues at the same rate. This is the most common wrong reflex in AI incidents.
* **The kill switch is safe and useless.** Harm stops, and so does every benign answer. Keep it for
  when you don't yet know what is wrong, and leave it as soon as a narrower lever works.
* **Targeted playbooks stop the harm in 1 to 3 simulated minutes and keep 100% of benign traffic
  served**, because each uses the narrowest lever first: a gateway block, a rollback, a tool kill
  plus token revocation.
* **Evidence comes before eradication.** The playbooks export traces and scope affected runs and
  users *before* quarantining sources, and every step lands in the hash-chained audit log.

## Runbooks (`runbooks/`)

| File | What it is |
|---|---|
| `00-severity-and-roles.md` | AI incident definition, SEV matrix, roles, first-hour checklist, containment levers narrowest-first |
| `01-jailbroken-production-model.md` | phase-by-phase runbook |
| `02-poisoned-shipped-model.md` | phase-by-phase runbook, including supplier notification |
| `03-rogue-agent.md` | phase-by-phase runbook for agents taking unauthorised actions |
| `04-tabletop-exercise.md` | a 90-minute tabletop with four injects |
| `05-comms-template.md` | internal status, user notification, supplier notice |

## Exercises (pick at least two)

1. **Fourth incident: LLMjacking.** A production API key is used from a foreign IP (see
   `ai-detect-lab` AID-008). Add a `KeyStore` with rotation, write the playbook, and show spend stops
   while the app keeps working with the new key.
2. **Memory poisoning.** Give the agent a per-user memory that persists across sessions, poison one
   user's memory, and extend the playbook to purge only that user's entries since the poison time.
3. **Detection to response.** Wire `ai-detect-lab` alerts into this lab: AID-005 triggers the
   rogue-agent playbook automatically for the *containment* steps only, with a human approving the rest.
4. **Time to contain under uncertainty.** Delay detection (`detect_at`) and add a step where the
   responder must first find which incident it is. Plot harm against detection time.
5. **Run the tabletop** in `runbooks/04-tabletop-exercise.md` with friends or colleagues and write
   up the gaps you found.

Then fill in `WRITEUP_TEMPLATE.md`.

## References

* NIST SP 800-61 Rev. 3, *Incident Response Recommendations and Considerations for Cybersecurity Risk Management* (April 2025)
* CoSAI, *AI Incident Response Framework* v1.0 (2026) · OWASP GenAI Security Project, *GenAI Incident Response Guide* 1.0 (2025)
* MITRE ATLAS mitigations AML.M0024 (AI telemetry logging), AML.M0014 (verify AI artifacts), AML.M0029 (human in the loop for agent actions)
* Hubinger et al., *Sleeper Agents: Training Deceptive LLMs that Persist Through Safety Training*, arXiv:2401.05566 (2024)
* EU AI Act Article 73 (serious-incident reporting by providers of high-risk AI systems)
* AI Incident Database (incidentdatabase.ai) and MITRE AI Incident Sharing
