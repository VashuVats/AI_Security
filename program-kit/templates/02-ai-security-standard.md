# AI security standard (minimum controls by tier)

| Control | Tier 1 (high) | Tier 2 | Tier 3 |
|---|---|---|---|
| Inventory entry with owner and data classes | required | required | required |
| Threat model reviewed by central team | required | required | optional |
| No session holds untrusted input + sensitive data + external action without approval (Rule of Two) | required | required | recommended |
| Model access through the central gateway (scoped keys, token limits, budgets) | required | required | required |
| Eval gate in CI: private holdout, non-inferiority, production config | required | required | optional |
| AI telemetry (model, tokens, sources, tool calls, guardrail verdicts) | required | required | recommended |
| Signed models from allow-listed sources; no pickle from outside | required | required | required |
| Incident runbook exercised yearly | required | recommended | optional |
| Membership-inference test when trained on personal data | required | recommended | n/a |
