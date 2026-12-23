# <Project name>: red-teaming a security ML model

*One paragraph: the model, its job, the four attacks, the headline numbers.*

## 1. System
- Data sources and provenance (curated vs feed), features, model, threshold and the FPR budget behind it
- How the model is exposed (API, batch, embedded) and what it returns

## 2. Threat model
- Attackers: phishers (evasion), feed contributors (poisoning), competitors (extraction), privacy attackers (membership)
- ATLAS technique per attacker; which assets each targets (detection, the model, the training data)

## 3. Findings
### F-n: <title>
- **ATLAS / NIST AI 100-2 class:**
- **Setup and PoC:** queries used, poisoned rows, metric before
- **Root cause:**
- **Fix and evidence after:** metric after, utility cost

## 4. Defences and trade-offs
Paste the `python -m app.evaluate` matrix. For each defence: what it stops, what it costs (AUC, detection at 1% FPR, latency, operational effort).

## 5. Adaptive attacks
At least one attack designed *after* seeing the defence (a new mutation family, a poison that evades the sanitizer). Did the defence hold?

## 6. Limits and next steps
## 7. References
