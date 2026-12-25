# Roadmap gap analysis: 6-module AI Security Engineer plan vs. the existing site

> **Update 2026-12-24: eight specialist tracks added.** Academy Unit 6 (Levels 18 to 25, electives that open after Level 11) and eight runnable labs cover the topics this plan only touched: detection and monitoring (`ai-detect-lab`), governance, risk and compliance (`grc-kit`), training-data pipeline security (`data-pipeline-lab`), supply chain and MLSecOps (`mlsecops-lab`), RAG security in depth (`rag-shield-lab`), privacy and model leakage (`privacy-lab`), red-team methodology and reporting (`redteam-kit`) and AI incident response (`ai-ir-lab`). Each level has a notebook in `academy/notebooks/`, and the Field Manual has matching sections (`#detect`, `#grc`, `#data-pipe`, `#mlsecops`, `#rag-acl`, `#privacy`, `#rt-method`, and a deeper `#ir`). Sources are in `research/specialist-tracks.md`. The "monitoring and detection" gap in Module 6 below is now covered with a lab.

> **Update 2026-12-22: all gaps below are now built.** Attack Range Modules 17–22 add 37 labs: 17 Guardrails & security testing (10), 18 Production AI security & security-by-design (9), 19 Agent autonomy: approvals, sandboxes & multi-agent trust (8), 20 RAG access control & secure ingestion (6), 21 Data & model poisoning (3), 22 Capstone (1 lab + the runnable `secure-rag-lab/` project). The Field Manual has new "Guardrails engineering" and "Production AI security & security-by-design" sections. Research briefs with sources are in `research/`.

Compared on 2026-12-22 against `index.html` (Field Manual), `attack-range.html` (Attack Range: 8 lab modules, ~35 labs, 12-step engineering roadmap with Courier builds) and `ai-tprm.html`.

Legend: **Covered** = theory plus a hands-on lab or build. **Partial** = theory only, or mentioned inside another topic. **Gap** = not there.

## Summary

| Module | Coverage | Main gaps |
|---|---|---|
| 1. Fundamentals | Strong | Security-by-design principles as a named section |
| 2. LLM app security | Strong | No hands-on lab for denial of service and training-data poisoning |
| 3. RAG security | Good | Metadata-filter attacks, document-level ACLs, secure ingestion lab |
| 4. Agent & MCP security | Strong | Labs for HITL bypass, sandbox escape, multi-agent trust |
| 5. Guardrails & testing | Partial | LLM Guard, content-safety classifiers, policy enforcement, rate limiting, a metrics page |
| 6. Production AI security | Weakest | Deployment, encryption, container/K8s, monitoring and detection, AI security policy |
| Portfolio project | Mostly covered by Courier | Courier is an email→CRM agent, not a RAG chatbot with per-document access control |

## 1. AI Security Fundamentals

| Topic | Status | Where |
|---|---|---|
| Traditional appsec vs AI security | Covered | Field Manual "The agent differs from the web app" |
| LLM threat landscape | Covered | Core mental models, kill chain, lethal trifecta |
| OWASP Top 10 for LLM | Covered | Field Manual section, tags across labs |
| MITRE ATLAS | Covered | Field Manual section, ATLAS IDs on modules |
| AI threat modeling | Covered | Roadmap step 1 (STRIDE) + lab "Threat-model Courier: find the trifecta" |
| Security-by-design principles | **Gap** | Ideas are spread across "Defences that actually hold", never named as principles |

## 2. LLM Application Security

| Topic | Status | Where |
|---|---|---|
| Direct prompt injection | Covered | Lab |
| Indirect prompt injection | Covered | Lab |
| Jailbreaking | Covered | Lab "Jailbreak & guardrail evasion", Crescendo build |
| System prompt extraction | Covered | Lab |
| Sensitive information disclosure | Covered | Lab + PII redaction bypass lab |
| Insecure output handling | Covered | Lab "Insecure output → XSS", build "No-links, no-code output layer" |
| Training data poisoning | **Partial** | KB poisoning and malicious weights labs exist; no lab on poisoning a fine-tune/training set |
| Denial of service | **Partial** | "Unbounded consumption / denial-of-wallet" is a theory topic, no lab |
| Excessive agency | Covered | Lab "Excessive agency / confused deputy" |

## 3. RAG Security

| Topic | Status | Where |
|---|---|---|
| RAG prompt injection | Covered | Indirect injection + KB poisoning labs |
| Malicious document injection | Covered | Lab "Knowledge-base poisoning" |
| Data poisoning | Covered | Roadmap step 4 build "Poison Courier's knowledge base, then defend it" |
| Cross-tenant data leakage | Covered | Lab "Cross-tenant retrieval (vector IDOR)" |
| Access control at retrieval time | Covered | RLS "filter before rank" in step 4 build |
| Metadata filtering security | **Gap** | No lab on tampering with or injecting into metadata filters |
| Sensitive information retrieval | Partial | Through the cross-tenant lab only; no role/document-level ACL scenario |
| Embedding & vector DB security | Covered | Lab "Embedding inversion" |
| Secure document ingestion | **Partial** | Listed in the step 4 build, no dedicated lab (file parsing, hidden text in PDFs, signed sources) |

## 4. AI Agent & MCP Security

| Topic | Status | Where |
|---|---|---|
| Agent tool abuse | Covered | Tool injection labs (SSRF, SQL, RCE) |
| Excessive permissions | Covered | Lab "Over-scoped agent token" |
| Unauthorized tool execution | Covered | Lab "MCP exposure & missing authz" |
| Tool poisoning | Covered | Labs: tool poisoning, rug-pull, tool shadowing |
| MCP security architecture | Covered | Field Manual "MCP hacking", OWASP MCP Top 10 |
| MCP authn/authz, OAuth 2.0 | Covered | Roadmap step 6 build "Auth broker for Courier" (OAuth 2.1, RFC 8693) |
| Credential management | Covered | Step 6, vault/KMS references |
| Human-in-the-loop approvals | **Partial** | "HITL bypass" theory topic, no lab |
| Sandboxing & execution isolation | **Partial** | "Sandbox & container escape" theory topic, no lab |
| Multi-agent trust boundaries | **Partial** | "Multi-agent & A2A abuse" theory topic, no lab |

## 5. AI Guardrails & Security Testing

| Topic | Status | Where |
|---|---|---|
| Input validation | Partial | Inside injection defences, no standalone treatment |
| Output validation | Covered | Roadmap step 7 |
| PII detection & masking | Covered | Step 5 build "Tokenizing PII proxy", PII bypass lab |
| Prompt injection detection | Partial | Classifiers mentioned (Prompt Guard etc.), never built or benchmarked |
| Content safety | **Gap** | No moderation / Llama Guard style content classification |
| Policy enforcement | **Gap** | No policy-as-code layer (e.g. OPA/Cedar on tool calls) |
| Structured output validation | Covered | Step 7: JSON schema, constrained decoding |
| Rate limiting | **Partial** | Only for model-extraction defence; not as an abuse/DoS control |
| Adversarial testing / red teaming | Covered | Step 8, "Fuzz a guardrail and measure ASR" lab |
| Security evaluation metrics | Partial | ASR is used throughout; no page on metrics (ASR, FPR, utility cost, confidence bounds) |
| NVIDIA NeMo Guardrails | Covered | Step 7 |
| LLM Guard | **Gap** | Not mentioned anywhere |
| Promptfoo | Covered | Step 8 + tools list |

## 6. Production AI Security

| Topic | Status | Where |
|---|---|---|
| Secure AI deployment | **Gap** | Only "AI infrastructure & deployment" overview in the Field Manual |
| API key & secret management | Partial | Covered for agents (step 6), not for app deployment |
| Encryption at rest & in transit | **Gap** | A handful of mentions |
| Network isolation | Partial | Egress control appears in labs, no deployment pattern |
| Container security | **Partial** | Theory only, no Kubernetes/container hardening content |
| Audit trails | Covered | Step 11 build "Tamper-evident audit trail" |
| Security monitoring | **Gap** | No detection engineering for LLM apps (what to log, alerts, OpenTelemetry/Langfuse traces) |
| Incident response | Covered | Field Manual "Incident response for AI systems" |
| AI security policies | **Gap** | Governance in step 11 (EU AI Act, NIST, ISO 42001), but no internal policy template |
| Continuous testing in CI/CD | Covered | Step 8 build "Red-team merge gate" |

## Portfolio project: "Secure AI Application Lab"

Courier already gives one defended system across all 12 builds (inbox agent + knowledge base + CRM). Against the roadmap's version:

| Requirement | Status |
|---|---|
| Build a RAG chatbot | Partial (Courier is an agent with RAG, not a chat UI) |
| Document-level access control | Partial (per-tenant RLS, not per-user/role document ACLs) |
| Direct & indirect injection simulation | Covered |
| Data leakage / unauthorized retrieval tests | Covered |
| Guardrails | Covered |
| Automated Promptfoo red-team | Covered (step 8) |
| Documented vulnerabilities, fixes, results | Partial (step 12 covers one advisory; no project write-up template) |

## Suggested additions, in priority order

1. **Production AI Security module** (new Attack Range module): deployment hardening, secrets, encryption, container/K8s isolation, LLM-specific monitoring and detection, an AI security policy template.
2. **Guardrails lab pack**: LLM Guard and a content-safety classifier side by side, prompt-injection detector benchmark, policy-as-code on tool calls, rate limiting against denial of wallet.
3. **Three agent labs** for existing theory: HITL approval bypass, sandbox escape from a code-exec tool, multi-agent trust (A2A) abuse.
4. **RAG additions**: metadata-filter injection lab, document-level ACL lab, poisoned-PDF ingestion lab.
5. **Denial-of-wallet lab** and **training-data poisoning lab** to close module 2.
6. **Portfolio track page**: a "Secure RAG chatbot" variant of Courier with role-based document ACLs, plus a vulnerability/fix/results write-up template for interviews.
7. **Short theory sections**: security-by-design principles, evaluation metrics.

## Update, December 2026: the last two topics, more videos, runnable labs

The two topics that were researched but never built in are now covered everywhere they fit:

| Topic | Academy | Attack Range | Field Manual | AI TPRM | Runnable lab |
|---|---|---|---|---|---|
| Confidential computing (encryption in use, TEEs, attestation-gated key release) | Level 11 chapter | 18.10 *Attest before you decrypt* + Module 18 theory and topic | `#cc` section | DDQ D9, D10; evidence item 11 | `model-vault-lab/` |
| Malicious files and parser DoS at ingestion (bombs, XXE, zip-slip, parser hangs, hidden text) | Level 9 chapter | 20.7 *Parser bomb* + Module 20 theory, walk step and topic | `#rag-parser` block | DDQ D11 | `ingest-gate-lab/` |

**Videos:** 79 more videos (149 in total), each checked live through YouTube oEmbed before it was added. Every video is labelled *Concept explainer* or *Hands-on project*, Hindi videos are tagged, and Indian creators are marked. The Watch page has filters for all three.

**Runnable labs:** five new projects next to `secure-rag-lab/`, each with real code, tests that prove every attack works with defences off and is blocked with them on, an evaluation matrix, a README and a write-up template. All run offline with a stub model, and with Ollama where a model helps.

| Lab | Covers | Tests |
|---|---|---|
| `ingest-gate-lab/` | L9, Module 20 (and 4): 18 ingestion attacks | 39 |
| `agent-guard-lab/` | L10, Modules 3, 6, 19: 9 agent and MCP attacks | 22 |
| `adversarial-ml-lab/` | L3, L8, Module 21: evasion, backdoor, extraction, membership inference | 10 |
| `model-vault-lab/` | L11, Module 18: signing, safe formats, 11 confidential computing attacks | 31 |
| `soc-agent-lab/` | L12, L13, L15, Module 16: LLM triage, 4 attacks, scorecard, Sigma gate | 12 |

Each academy level these labs support now ends with a practice step that links its lab, and Level 17 has a portfolio table of all six.

## Update, December 2026: seven more tracks

A second gap review found seven areas still thin. All seven are now built in, in the same style as the specialist tracks:

| Gap | Academy | Attack Range | Field Manual | Runnable lab | Tests |
|---|---|---|---|---|---|
| Hands-on labs for the eight Unit 6 tracks | Levels 18–25 link them | Module 23 (8 labs) | existing sections | the eight Unit 6 labs | — |
| Multi-agent systems and memory | Level 26 | Module 24 (3 labs) | `#ma-sec` | `swarm-guard-lab/` | 22 |
| Inference servers, GPUs and tenant isolation | Level 27 | Module 25 (3 labs) | `#infer-sec` | `inference-infra-lab/` | 24 |
| Economics and abuse | Level 28 | Module 26 (3 labs) | `#econ-sec` | `abuse-economics-lab/` | 27 |
| Evaluation and assurance | Level 29 | Module 27 (2 labs) | `#assure-sec` | `assurance-lab/` | 13 |
| CVE casebook, incidents and a full-chain capstone | Level 30 | Module 28 (3 labs) | `#casebook` | `cve-casebook-lab/` | 37 |
| Careers and running an AI security program | Level 31 | Module 29 (2 labs) | `#program` | `program-kit/` | 6 |

Each new Academy level has a Jupyter notebook generated from the tested lab code. Sources are in `research/advanced-tracks.md`.

## Update, December 2026: frontier tracks

A third gap review listed 17 remaining gaps. Built:

| Gap | Academy | Field Manual | Runnable lab | Tests |
|---|---|---|---|---|
| Coding agents and AI dev tools | Level 32 | `#fr-coding` | `coding-agent-lab/` | 27 |
| Agent skills and plugin marketplaces | Level 33 | `#fr-skills` | `skill-registry-lab/` | 24 |
| Browser and computer-use agents | Level 34 | `#fr-browser` | `browser-agent-lab/` | 23 |
| Enterprise copilots, SaaS agents and shadow AI | Level 35 | `#fr-copilot` | `copilot-tenant-lab/` | 23 |
| Local MCP and developer tools | Level 36 | `#fr-localmcp` | `local-mcp-lab/` | 24 |
| AI-enabled attackers and deepfake fraud | Level 37 | `#fr-threats` | `ai-threat-hunt-lab/` | 23 |
| AI-generated code and vibe-coded apps | Level 38 | `#fr-vibe` | `vibe-audit-lab/` | 29 |
| Frontier risks (AI control, provenance, embodied AI, federated / quantization / merge backdoors) | Level 39 | `#fr-frontier` | `frontier-risks-lab/` | 29 |
| Runtime agent control plane | new chapter in Level 26 | `#fr-notes` | — | — |
| Reasoning-model / CoT hijacking | new chapter in Level 9 | `#fr-notes` | — | — |
| Whisper Leak network side channel | new chapter in Level 27 | `#fr-notes` | — | — |
| Agent and workload identity (WIMSE) | new chapter in Level 10 | `#fr-notes` | — | — |
| Testing standards (OWASP AI Testing Guide, NIST overlays, AIUC-1) | note in Level 19, chapter in Level 29 | `#fr-notes` | — | — |
| Agentic commerce (AP2) | new chapter in Level 28 | `#fr-notes` | — | — |

**Not built: Attack Range modules for the frontier tracks.** There are no in-browser Attack Range modules or labs for Levels 32 to 39 yet. The runnable labs above cover the same attacks and controls.

Sources are in `research/frontier-tracks.md`.
