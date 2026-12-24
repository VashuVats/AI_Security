# <Project name>: detection and monitoring for an LLM application

*One paragraph: the system, what you log, what you detect, how well (with numbers), what you still miss.*

## 1. System and telemetry
- Application, model and provider, tools, data sources
- Event schema (table): fields, which OTel GenAI attributes, what is hashed or redacted, retention

## 2. Threat model to detection map
| Threat | ATLAS / OWASP | Detector | Data it needs |
|---|---|---|---|

## 3. Detectors
For each: logic, threshold and why, known false positives, the KQL/SPL version

## 4. Evaluation
- Labelled set: size, source, how labels were made
- Per-scenario detection, false-positive rate, alerts per day, incidents per day
- Ablation: which detector is the only cover for which scenario
- Drift: metrics watched, PSI thresholds, one shift you found

## 5. SIEM integration
- Format shipped, transport, index/table, correlation rule, the playbook each incident links to

## 6. Evasions and limits
- At least one evasion you found for each family, and what would catch it

## 7. Next steps and references
