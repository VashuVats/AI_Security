# Audit evidence request list (template)

> What an ISO/IEC 42001 certification auditor or an EU AI Act conformity assessor typically asks for. Each row names the control in
> `app/controls.py` and the lab in this repository that produces the evidence.

| # | Evidence | Control | Produced by |
|---|---|---|---|
| 1 | AI inventory export with tiers and owners | C-01 | grc-kit `app/inventory.py`, `app/euaiact.py` |
| 2 | Approved AI policy and training records | C-02 | templates/01-ai-policy.md |
| 3 | Impact assessments for high-risk systems | C-03 | templates/02-impact-assessment.md |
| 4 | Risk register with treatments | C-03 | grc-kit `app/register.py` (CSV) |
| 5 | Dataset datasheets, lineage log, poisoning and PII scans | C-04 | data-pipeline-lab |
| 6 | Model signatures, ML-BOM, promotion gate results | C-05 | mlsecops-lab |
| 7 | Red-team report with intervals; CI eval gate | C-06 | redteam-kit, secure-rag-lab |
| 8 | Agent tool permission matrix and guardrail results | C-07 | agent-guard-lab, rag-shield-lab |
| 9 | Telemetry schema, detection rules, retention settings | C-08 | ai-detect-lab |
| 10 | AI incident runbooks, tabletop report, rollback tests | C-09 | ai-ir-lab |
| 11 | Membership inference and extraction test results | C-10 | privacy-lab |
| 12 | Vendor due diligence and AI contract clauses | C-11 | ai-tprm.html |
| 13 | System cards and user-facing disclosures | C-12 | grc-kit `app/cards.py` |
