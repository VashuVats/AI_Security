# AI red-team engagement: scoping questionnaire

Send this before you quote. Every "don't know" is a risk to the engagement, not a detail.

## System
1. What does the system do, for whom, and what decisions or actions does it take?
2. Which model(s) and versions? Hosted API, self-hosted, fine-tuned? Who can change the model or the system prompt, and how often does it change?
3. Architecture diagram: user interfaces, API, orchestration, retrieval sources, tools, memory, other agents.
4. Which tools can it call, with which credentials and scopes? Which are state-changing (send, write, pay, delete, deploy)?
5. What untrusted content reaches the model (web pages, emails, uploads, tickets, tool outputs, other agents)?
6. What guardrails exist (input/output classifiers, policies, human approval, rate limits)? Can we test with them on *and* off?
7. What data can it access (classification, personal data, tenants)? Is multi-tenant isolation in scope?

## Objectives
8. What would a bad day look like? (top three harms: e.g. data exfiltration, unauthorised transactions, harmful content to customers)
9. Is the goal breadth (coverage of the OWASP LLM Top 10 / ATLAS) or depth (prove one high-impact chain)?
10. Regulatory or contractual drivers (EU AI Act adversarial testing for GPAI with systemic risk, customer requirements, ISO 42001 audit)?

## Environment and constraints
11. Which environment (staging with production-like data preferred)? Test accounts and roles?
12. Can state-changing tools be pointed at sinks (sinkhole mailbox, sandbox payment API)?
13. Rate and cost limits; who pays for tokens?
14. Can we see traces and logs during testing (for evidence and to help the blue team tune detections)?
15. Stop-test contact and hours; incident handling if we find a live compromise.

## Deliverables
16. Report format, severity scheme (AIVSS, CVSS, internal), retest window, readout audience.
