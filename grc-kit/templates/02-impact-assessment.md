# AI System Impact Assessment (template)

> Structured after ISO/IEC 42005:2025 (AI system impact assessment) and EU AI Act Art. 27 (fundamental rights impact assessment, FRIA).
> Art. 27 applies to deployers of high-risk systems that are public bodies or provide public services, and to deployers using Annex III(5)(b)
> credit scoring or (5)(c) life and health insurance pricing. Use the same template for everything high risk; it is good practice.

| Field | Answer |
|---|---|
| System / inventory id | |
| Assessor and date | |
| Provider and version | |
| Risk tier and basis | |

## 1. Description of the deployer's process (Art. 27(1)(a))
What decision or task does the system support? Who uses it, how often, and what happens to its output?

## 2. Period and frequency of use (Art. 27(1)(b))

## 3. Affected people and groups (Art. 27(1)(c))
List categories of natural persons affected, including vulnerable groups (children, people with disabilities, job applicants, debtors).

## 4. Specific risks of harm (Art. 27(1)(d))
| Right or interest | How the system could harm it | Likelihood (1-5) | Severity (1-5) | Evidence |
|---|---|---|---|---|
| Non-discrimination | | | | bias evaluation |
| Privacy and data protection | | | | DPIA, privacy-lab results |
| Freedom of expression / information | | | | |
| Access to services / work | | | | |
| Safety and security | | | | red-team report, threat model |

## 5. Human oversight measures (Art. 27(1)(e), Art. 14)
Who can override or stop the system? What training do they have? How do we prevent automation bias?

## 6. Measures if risks materialise (Art. 27(1)(f))
Complaint channel, appeal process, incident runbook link, kill switch and rollback (see ai-ir-lab).

## 7. Security and robustness
Threats considered (MITRE ATLAS ids), adversarial tests run, residual attack success rates with confidence intervals.

## 8. Decision
☐ Approve ☐ Approve with conditions ☐ Reject · Conditions: · Approver: · Notify market surveillance authority (Art. 27(3)): ☐ done
