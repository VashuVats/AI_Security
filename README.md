# AI Security

A self-contained, static learning site for AI / LLM security, plus a set of runnable hands-on labs.
It takes a security analyst from zero AI knowledge to AI security engineer.

## The site

| Page | What it is |
| --- | --- |
| [`index.html`](index.html) | **AI Security Field Manual**: the reference guide. Threat models, attack classes (prompt injection, jailbreaks, data and model poisoning, agent/tool abuse, supply chain, RAG and parser attacks, and more), guardrails engineering, production AI security, defenses, and curated links to papers, frameworks and practice ranges. |
| [`academy.html`](academy.html) | **AI Security Academy**: a learning path of eighteen core levels in five units, plus a sixth unit of eight specialist tracks (Levels 18 to 25: detection and monitoring, GRC, data-pipeline security, supply chain and MLSecOps, RAG security, privacy, red-team methodology, AI incident response) and a seventh unit of six advanced tracks (Levels 26 to 31: multi-agent systems and memory, inference infrastructure, economics and abuse, evaluation and assurance, a CVE casebook with a full-chain capstone, and careers and the AI security program) and an eighth unit of eight frontier tracks (Levels 32 to 39: coding agents, agent skills and plugin marketplaces, browser and computer-use agents, enterprise copilots and shadow AI, local MCP, AI-enabled attackers, vibe-coded apps, and frontier risks), all opening after Level 11. Each level has Learn, Watch, Practice and Checkpoint sections, with quizzes that unlock the next level. Unit content lives in [`academy/`](academy/), and each level's Jupyter notebook is in [`academy/notebooks/`](academy/notebooks/). |
| [`attack-range.html`](attack-range.html) | **AI Attack Range**: an interactive lab UI. Work through modules step by step (including Modules 17 to 22: guardrails, production security, agent autonomy, RAG access control, poisoning and the capstone; Module 23 with one lab per specialist track; Modules 24 to 29 for the advanced tracks; and Modules 30 to 37 for the frontier tracks, Academy Levels 32 to 39), read the theory, then try the matching lab. |
| [`ai-tprm.html`](ai-tprm.html) | **AI Third-Party Risk Management**: a guide and toolkit for assessing AI vendors and models. |

All pages are single HTML files with inline CSS and JS (the Academy also loads `academy/unit-*.js`). There is no build step.

### Deep dives

Every module has an in-depth layer on top of the breadth-first material. It is optional and never blocks progress.

| Where | What you get | Files |
| --- | --- | --- |
| Academy, all 40 levels | A **Deep dive** room per level: two in-depth chapters with code and worked numbers, a five-phase graded scenario, an eight-question weighted exam, a practical task with a four-level rubric, and instructor notes. Grade = scenario 30% + exam 40% + rubric 30%, banded A to F. | [`academy/deep-core.js`](academy/deep-core.js), [`academy/deep-1.js`](academy/deep-1.js) to [`academy/deep-8.js`](academy/deep-8.js) |
| Attack Range, all 37 modules | A fifth **Deep dive** step: a scoped engagement (scope, out of scope, objectives), the kill chain with evidence to capture, six graded challenges (bronze, silver, gold; 100 points with time estimates), the defender's view with a verification metric, common mistakes, interview prep and a self-scored write-up rubric. Grade = 60% challenges + 40% rubric. | [`attack-range-deep.js`](attack-range-deep.js) to [`attack-range-deep-5.js`](attack-range-deep-5.js) |
| All 28 labs and kits | A `DEEP_DIVE.md` in each folder: a realistic engagement, a guided walkthrough with the output you should see, six graded challenges, scoring bands, a write-up rubric and instructor notes. Included in each zip. | `*/DEEP_DIVE.md` |
| Field Manual, all 66 sections | A collapsible **Deep dive** panel: a worked scenario with what good looks like, an implementation checklist, a way to test it yourself, a self-check with answers, and links into the Academy, Attack Range and labs. | [`index-deep.js`](index-deep.js) to [`index-deep-3.js`](index-deep-3.js) |

Progress and grades are stored in your browser's local storage only.

## Hands-on labs

Each lab is a small Python project with a README, a write-up template, an attack suite and tests. A zipped copy sits next to each folder for download from the site.

| Lab | What you do |
| --- | --- |
| [`secure-rag-lab/`](secure-rag-lab/) | Capstone: attack and defend a local RAG chatbot with document-level access control, prompt-injection defences, guardrails and a promptfoo config. |
| [`agent-guard-lab/`](agent-guard-lab/) | Hijack a tool-using agent through poisoned, shadowing and rug-pull MCP servers, then guard it with policy and approvals. |
| [`ingest-gate-lab/`](ingest-gate-lab/) | Build a hardened document-ingestion gate for RAG: hidden text, PDF and XML attacks, parser bombs and sandboxing. |
| [`model-vault-lab/`](model-vault-lab/) | Protect model weights at rest, in use and in the supply chain, including "attest before you decrypt". |
| [`adversarial-ml-lab/`](adversarial-ml-lab/) | Attack and defend a phishing-URL detector with evasion, poisoning and extraction. |
| [`soc-agent-lab/`](soc-agent-lab/) | Inject an AI alert-triage agent through its own logs, and check LLM-drafted Sigma rules. |
| [`ai-detect-lab/`](ai-detect-lab/) | Detect nine attacks in a day of LLM telemetry (OTel GenAI fields), ship alerts as ECS/HEC/CEF with KQL and SPL rules, correlate incidents and spot model drift. Academy Level 18. |
| [`grc-kit/`](grc-kit/) | Run an AI governance programme: inventory, EU AI Act triage with post-Omnibus dates, a control library mapped to NIST AI RMF, ISO/IEC 42001, the EU AI Act and ATLAS, a risk register, audit readiness and system cards. Academy Level 19. |
| [`data-pipeline-lab/`](data-pipeline-lab/) | Find a backdoor, a label-flip campaign, a flood and leaked PII in a training set; lineage logs and a poisoning curve. Academy Level 20. |
| [`mlsecops-lab/`](mlsecops-lab/) | Build a model promotion gate (pickle allowlist, whole-repo signing, SLSA provenance, dependency checks, ML-BOM) and break it ten ways. Academy Level 21. |
| [`rag-shield-lab/`](rag-shield-lab/) | Chunk-level ACLs, fail-closed metadata, filter injection, retrieval poisoning and embedding inversion. Academy Level 22. |
| [`privacy-lab/`](privacy-lab/) | Membership inference (loss and LiRA), attribute inference, extraction and canary exposure, then DP-SGD with a real privacy accountant. Academy Level 23. |
| [`redteam-kit/`](redteam-kit/) | Scope, plan, measure (Wilson intervals), score (OWASP AIVSS) and report an AI red-team engagement, with templates and a sample report. Academy Level 24. |
| [`ai-ir-lab/`](ai-ir-lab/) | Contain three AI incidents with targeted levers (tool kill switches, token revocation, signed rollback, KB quarantine), forensics and six runbooks. Academy Level 25. |
| [`swarm-guard-lab/`](swarm-guard-lab/) | Four agents on a bus with shared memory: message forgery, prompt infection, memory poisoning, tool-chain exfiltration, confused deputy and runaway autonomy against six switchable controls. Academy Level 26. |
| [`inference-infra-lab/`](inference-infra-lab/) | A multi-tenant inference server: digest traversal, pickle deserialisation, prefix-cache timing, GPU leftovers, streaming side channels and adapter theft, plus a deployment scanner with a CVE table. Academy Level 27. |
| [`abuse-economics-lab/`](abuse-economics-lab/) | A metering gateway against six cost attacks (context flood, output amplification, reasoning decoys, agent loops, LLMjacking, free-tier farming), with spend measured off, on and ablated. Academy Level 28. |
| [`assurance-lab/`](assurance-lab/) | Release gates that can and can't be fooled: Wilson intervals, non-inferiority, contamination, utility, scorer kappa, an assurance-case generator and CUSUM monitoring. Academy Level 29. |
| [`cve-casebook-lab/`](cve-casebook-lab/) | Eight real AI CVEs as vulnerable and patched models with exploits and tests, nine sourced incidents, and the AcmeAssist full-chain capstone with a cheapest-fix-set optimiser. Academy Level 30. |
| [`program-kit/`](program-kit/) | Run an AI security program and get hired into one: maturity assessment and roadmap, KPIs and a board report from an inventory, role gaps, a scored interview bank and five templates. Academy Level 31. |
| [`coding-agent-lab/`](coding-agent-lab/) | Seven 2025-26 coding-agent advisory patterns (planted hooks, git hooks, symlink escapes, auto-trusted workspaces, git argument injection, repository escape, CI comment injection) with one control each. Academy Level 32. Attack Range Module 30. |
| [`skill-registry-lab/`](skill-registry-lab/) | Run a skill marketplace's review pipeline against six malicious agent skills modelled on the 2026 ClawHub campaigns. Academy Level 33. Attack Range Module 31. |
| [`browser-agent-lab/`](browser-agent-lab/) | Six page-borne attacks on an agentic browser (cross-site takeover, inbox injection, hidden text, screenshot injection, on-screen TOCTOU, URL exfiltration) and six controls. Academy Level 34. Attack Range Module 32. |
| [`copilot-tenant-lab/`](copilot-tenant-lab/) | Audit and fix a misconfigured enterprise AI tenant: oversharing, unlabelled regulated data, ForcedLeak-style output, agent discovery, connector overreach and shadow AI. Academy Level 35. Attack Range Module 33. |
| [`local-mcp-lab/`](local-mcp-lab/) | Show that localhost is not a boundary: local MCP services attacked from a browser, the LAN and malicious servers, with six controls. Academy Level 36. Attack Range Module 34. |
| [`ai-threat-hunt-lab/`](ai-threat-hunt-lab/) | Hunt LLM-calling malware, AI CLI abuse and a deepfake payment request in a day of telemetry, with Sigma-style rules and zero false positives. Academy Level 37. Attack Range Module 35. |
| [`vibe-audit-lab/`](vibe-audit-lab/) | Scan, exploit and fix an AI-generated app: missing row-level security, inverted auth, leaked service key, IDOR, SQL injection and a hallucinated package. Academy Level 38. Attack Range Module 36. |
| [`frontier-risks-lab/`](frontier-risks-lab/) | Six small models: watermark removal vs signed provenance, federated and quantization backdoors, a malicious LoRA merge, a robot steered by scene text, and AI control. Academy Level 39. Attack Range Module 37. |

Typical setup for a lab:

```bash
cd secure-rag-lab
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
pytest
```

See each lab's README for its attacks, defences and exercises.

## Other material

- [`research/`](research/): research briefs with sources (agents, guardrails, production, RAG poisoning, the eight specialist tracks, the six advanced tracks in [`research/advanced-tracks.md`](research/advanced-tracks.md), and the eight frontier tracks in [`research/frontier-tracks.md`](research/frontier-tracks.md)).
- [`roadmap-gap-analysis.md`](roadmap-gap-analysis.md): how the site maps to a six-module AI Security Engineer plan.
- [`academy/_build/`](academy/_build/): sources used to build the Academy unit files and lab snippets.
- [`screenshots/`](screenshots/): views of each page across design iterations.

## Run it

Open any of the HTML pages directly in a browser, or serve the folder:

```bash
python3 -m http.server 8000
# then visit http://localhost:8000/
```

It also works as-is on GitHub Pages (Settings > Pages > deploy from the `main` branch root).

## Screenshots

| Field Manual | Academy | Attack Range | AI TPRM |
| --- | --- | --- | --- |
| ![Field Manual](screenshots/live-run/index.png) | ![Academy](screenshots/live-run/academy.png) | ![Attack Range](screenshots/live-run/attack-range.png) | ![AI TPRM](screenshots/live-run/ai-tprm.png) |

## Disclaimer

This material is for education and authorized security testing only. Only test systems you own or have explicit permission to assess. Credentials and keys that appear in the labs are fake or are published documentation examples.
