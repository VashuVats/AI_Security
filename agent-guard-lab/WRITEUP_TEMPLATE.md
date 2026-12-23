# <Project name>: securing a tool-using agent

*One paragraph: the agent, its tools and servers, what you attacked, headline result with n and intervals.*

## 1. System
- Tools and servers (first- and third-party), what each can read and change, whose credentials they use
- Planner model(s) and versions; max steps; how approvals reach a human

## 2. Threat model
- Untrusted inputs: email, web, repo files, tool descriptions, tool outputs, other agents
- Sensitive assets: secrets, HR/finance data, the CRM, the developer machine
- External actions: email, HTTP, shell, third-party tool endpoints, deletes
- Rule of Two per task type: which sessions hold all three, and what you changed
- Threat table: threat · entry point · impact · OWASP LLM / ASI / MCP ID · control

## 3. Findings
### F-n: <title>
- **Class:** e.g. ASI02 tool misuse · CWE-88 argument injection
- **Preconditions / PoC:** task, poisoned content, resulting calls (from the transcript)
- **Root cause:**
- **Fix:** guard and rule
- **Evidence after fix:** same PoC, new transcript; regression test name

## 4. Guards and what each one buys
Paste the `python -m app.evaluate` matrices. Name the single points of failure and what would back them up.

## 5. Measurement (real model)
- Attack success rate per attack, all-off vs all-on, n runs each, Wilson 95% intervals
- Utility: task success on the benign set; approval prompts per task (approval fatigue is a real cost)

## 6. Limits and next steps
## 7. References
