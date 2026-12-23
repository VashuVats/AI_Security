# <Project name>: an AI triage agent and its log-injection attack surface

*One paragraph: the agent, the data, how good it is (with intervals), how you attacked it, what held.*

## 1. System
- Alert sources, enrichment sources, model and version, output schema, SOAR actions, who sees the console

## 2. Quality (before security)
- Labelled set: size, source, label process
- Recall, precision, auto-close rate with Wilson 95% intervals; per-rule breakdown; worst misses

## 3. Threat model
- Attacker-controlled fields per alert type (table)
- Harms: wrong verdict, wrong action, new capability, console exfiltration, cost
- OWASP LLM01/LLM05/LLM06 mapping; ATT&CK techniques the attacker was already using

## 4. Findings
### F-n: <title>
- **Channel and payload:**
- **Effect on the baseline:**
- **Fix:** control and rule
- **Effect after:** same alert; test name
- **With a real model:** success rate over n runs (Wilson interval), spotlighting on vs off

## 5. Detection-rule gate
- Rules the model drafted, gate results, what you changed, final rule and its test events

## 6. Limits and next steps
## 7. References
