# Runbook: agent taking unauthorised actions

**Trigger:** AID-005 (sensitive tool after untrusted content), AID-006 (tool outside profile), a
user report, or a downstream system alert (mail gateway, DLP, cloud audit log).

| Phase | Step | Lever / evidence |
|---|---|---|
| Contain | Kill the offending tool for the agent (minute 1) | per-tool switch |
| Contain | Revoke the agent's delegated tokens; check for tokens it minted or shared | `vault.revoke_agent()` |
| Contain | If the action class is unclear: degraded mode `no_tools` | |
| Evidence | For every tool call: the trace, the retrieved documents, memory entries, model digest | `reconstruct(rid)` |
| Scope | Which documents or memory entries drove the calls; every other run that retrieved them | `runs_that_retrieved(doc)` |
| Eradicate | Quarantine the source; purge or roll back memory to a snapshot before the poison | `kb.quarantine_source`, `kb.restore` |
| Eradicate | Undo the actions where possible (recall email, revert records, rotate exposed secrets) | |
| Recover | Re-enable the tool only with a control that would have stopped this: recipient allowlist, human approval, rule of two | Level 10, agent-guard-lab |
| Learn | Why did the agent hold this capability together with untrusted input? | lethal trifecta review |

Done when: the exposed data is known, the poisoned input cannot be retrieved, and the tool is back behind a control.
