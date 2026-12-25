# Runbook: poisoned or backdoored model in production

**Trigger:** a canary or backdoor scan fires, users report odd targeted behaviour, a vendor or model
hub advisory names a model you run, or a signature/digest check fails.

| Phase | Step | Lever / evidence |
|---|---|---|
| Triage | Confirm the trigger on prod and on the previous version; confirm the digest of what is serving | `registry.verify()` |
| Contain | Quarantine the version and roll back to the last version that verifies and predates the poisoned data | `quarantine` + `rollback` |
| Contain | If no clean version exists: degraded mode or static fallback | |
| Scope | Every response from the poisoned digest that carried the payload; affected users | `runs_served_by` + output search |
| Eradicate | Block payload infrastructure (domains, IPs); reset credentials of affected users | proxy, IdP |
| Root cause | Which dataset or base model introduced it? Check provenance, lineage and signatures; find every model built from it | data-pipeline-lab, mlsecops-lab |
| Notify | Users who received payloads; the model or data supplier; regulators if personal data was compromised | privacy and legal |
| Recover | Retrain from clean, provenance-verified data; pass backdoor and behaviour scans; sign and re-promote | |
| Learn | Why did signing, scanning or evals not stop promotion? | |

Done when: no version built from the poisoned input is deployable, and the promotion gate would block this case.
