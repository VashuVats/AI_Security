# AI Policy (template)

> Maps to ISO/IEC 42001 A.2.2 (AI policy), A.2.4 (review), NIST AI RMF GOVERN 1.1 to 1.2, EU AI Act Art. 4 (AI literacy).
> Replace everything in angle brackets. Keep it to two pages; put detail in standards that this policy points to.

**Owner:** <CISO / Chief Risk Officer> · **Approved by:** <board or exec committee> · **Version:** 1.0 · **Next review:** <date, at most 12 months>

## 1. Purpose and scope
This policy sets the rules for building, buying and using AI systems at <Organisation>. It applies to every employee, contractor and
vendor that develops, procures, deploys or operates an AI system on our behalf, including general-purpose AI tools used for work.

## 2. Principles
1. **Inventory first.** Every AI system is registered in the AI inventory before it touches production data (C-01).
2. **Risk-proportionate controls.** Controls scale with the system's risk tier (prohibited / high / limited / minimal).
3. **Human accountability.** Each system has a named business owner and a named technical owner.
4. **Secure by default.** AI systems follow the secure development, supply chain, monitoring and incident standards (C-04 to C-09).
5. **Transparency.** People are told when they interact with AI or receive AI-generated content (EU AI Act Art. 50).

## 3. Prohibited uses
- Any practice in EU AI Act Art. 5, including emotion recognition at work, social scoring and untargeted face scraping.
- Entering <restricted / secret> data into AI tools not approved for that class.
- Fully automated decisions with legal or similarly significant effect on people without approved human oversight.

## 4. Roles
| Role | Accountable for |
|---|---|
| AI Governance Committee | approving high-risk systems, accepting residual risk above "medium" |
| System owner | inventory entry, impact assessment, system card, evidence |
| Security | threat model, adversarial testing, monitoring, incident response |
| Privacy / DPO | DPIA, data minimisation, data subject rights |
| Procurement | third-party AI due diligence and contract clauses |

## 5. Lifecycle gates
Intake → classification → impact assessment (high risk) → security review and red team → approval → deployment → monitoring → annual review → retirement.

## 6. AI literacy
All staff complete AI awareness training within <30> days of joining; builders and operators complete role-based training yearly.

## 7. Exceptions and enforcement
Exceptions are time-boxed, approved by the AI Governance Committee and recorded in the risk register. Breaches follow the disciplinary policy.
