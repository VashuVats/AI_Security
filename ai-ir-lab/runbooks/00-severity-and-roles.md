# AI incident severity, roles and first-hour checklist

## What counts as an AI incident
Any event where an AI system (model, RAG pipeline, agent, or the infrastructure serving them) causes
or could cause harm through its *AI-specific* behaviour: unsafe or false output at scale, leakage of
data through the model, an agent taking unauthorised actions, a compromised model or dataset, abuse of
AI credentials (LLMjacking), or a safety regression after a model change.

## Severity

| Sev | Definition | Examples | Response target |
|---|---|---|---|
| SEV-1 | Confirmed harm to users, data or systems, or ongoing unauthorised actions | backdoored model sending phishing links; agent exfiltrating data; secrets leaked in output to external users | page now; contain within 15 min |
| SEV-2 | Exploitable weakness actively used, harm limited or unconfirmed | public jailbreak works on prod; system prompt with internal URLs extracted; stolen API key used for spend only | contain within 1 h |
| SEV-3 | Weakness found, no evidence of exploitation | red-team finding on staging; drift alert on refusal rate | next business day |
| SEV-4 | Quality or policy issue with low security impact | hallucinated policy answer reported once | backlog |

Bump one level if the system is customer-facing, handles regulated data, or can act (send, buy, delete, deploy).

## Roles
* **Incident lead**: owns decisions and the timeline.
* **AI platform on-call**: registry, switches, gateway, model rollback.
* **Application owner**: knows what the agent is allowed to do and who uses it.
* **Detection / forensics**: pulls traces, scopes the blast radius.
* **Privacy and legal**: personal data, regulatory notification (GDPR 72 h, DPDP Act, EU AI Act serious-incident reporting for providers of high-risk systems).
* **Comms**: users, customers, model or data vendors.

## First hour
1. Open the incident channel and start the timeline (UTC).
2. Confirm: replay the reported input against production in a sandbox, without side effects.
3. Contain with the **narrowest lever that stops the harm** (see the lever table below).
4. Preserve evidence *before* more changes: traces, retrieved documents, model digest, tool calls, the audit-log hash.
5. Scope: which versions, documents, credentials, users and time window.
6. Decide on notification with privacy and legal.

## Containment levers, narrowest first

| Lever | Stops | Cost |
|---|---|---|
| Block a pattern / input at the gateway | one jailbreak or trigger | trivial; easily bypassed by rephrasing |
| Kill one tool | an agent action class | feature loss for that tool |
| Revoke the agent's delegated tokens | everything the agent can do with them | must re-issue later |
| Quarantine a KB source or memory entries | a poisoned input | some answers degrade |
| Roll back the model to last-known-good | a bad model version | lose the new version's improvements |
| Degraded mode (no tools / read-only / static fallback) | all actions, or all generation | large |
| Global kill switch | everything | the service is down |

A restart is **not** a containment lever for AI incidents: weights, knowledge bases, memory and
tokens all survive it (see `python -m app.evaluate`).
