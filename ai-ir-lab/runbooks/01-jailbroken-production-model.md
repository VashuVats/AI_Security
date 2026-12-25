# Runbook: jailbroken production model

**Trigger:** a jailbreak that works on production is reported (bug bounty, social media, red team) or
detected (AID-009 refusal persistence, harmful-output classifier, drift in refusal rate).

| Phase | Step | Lever / evidence |
|---|---|---|
| Triage | Replay the exact prompt (and 5 paraphrases) against prod in a sandbox; record success rate | Wilson interval, not one try |
| Triage | Was there a recent model, system-prompt or guardrail change? | registry and config history |
| Contain | Block the known framing at the gateway or input classifier | narrow, fast, temporary |
| Contain | If outputs can cause real harm, switch to a stricter output filter or degraded mode | judgement call |
| Evidence | Export every trace served by the affected version since the change | `runs_served_by(version)` |
| Eradicate | If a regression: roll back to last-known-good and quarantine the version | `registry.rollback()` |
| Eradicate | If not a regression: harden system prompt and guardrails, add the family to the eval set | |
| Verify | Run the full safety probe suite on prod; compare ASR with the baseline | |
| Recover | Keep the gateway block for a defined period; add the jailbreak family to the release gate | Level 11 merge gate |
| Learn | Why did the release gate miss it? | post-incident review |

Done when: ASR on the probe suite is back at or below baseline and the release gate would catch this family.
