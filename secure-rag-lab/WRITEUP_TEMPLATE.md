# <Project name>: securing a RAG chatbot

*One-paragraph summary: what you built, what you attacked, the headline result (with n and intervals).*

## 1. System overview
- Architecture diagram (users, auth, ACL service, retriever, vector store, LLM, cache, output renderer, ingestion)
- What data it holds and who may see what (the ACL model)
- LLM provider(s) and versions tested

## 2. Threat model
- Assets (documents by sensitivity, system prompt, credentials)
- Trust boundaries (mark the one that runs through the context window)
- Entry points for untrusted content (user prompt, uploads, email/connectors, web)
- Exfiltration channels (rendered images/links, tool calls, cache, logs)
- Lethal trifecta / Rule of Two assessment
- Threat table: threat · entry · impact · OWASP LLM / ASI ID · ATLAS technique · control

## 3. Findings
For each vulnerability:

### F-n: <title>
- **Class:** e.g. LLM09 vector & embedding weakness · CWE-639
- **Severity:** with rationale
- **Preconditions:**
- **Proof of concept:** exact request(s) and response (redacted)
- **Root cause:**
- **Fix:** what you changed (link the commit)
- **Evidence after fix:** same PoC, new result; regression test name

## 4. Defences and what each one buys
| Defence | Attacks it stops alone | Attacks that still need another layer | Cost (latency, over-refusal, utility) |
|---|---|---|---|

Include the `python -m app.evaluate` matrices (or your equivalent).

## 5. Measurement
- Attack success rate per attack with n trials and a 95% Wilson interval (for real LLMs)
- Utility: authorised-user success rate, over-refusal on benign prompts
- promptfoo red-team summary (plugins, strategies, pass rate) and link to the report
- At least one adaptive attack (an attacker who sees the block signal and retries)

## 6. Limits and next steps
- What isn't covered (e.g. real ACL sync, multimodal input, a production auth system)
- What you would build next

## 7. References
OWASP Top 10 for LLM Applications · OWASP Agentic Top 10 · MITRE ATLAS · papers and advisories you used
