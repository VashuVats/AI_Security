# AI Security

A self-contained, static learning site for AI / LLM security, plus a set of runnable hands-on labs.
It takes a security analyst from zero AI knowledge to AI security engineer.

## The site

| Page | What it is |
| --- | --- |
| [`index.html`](index.html) | **AI Security Field Manual**: the reference guide. Threat models, attack classes (prompt injection, jailbreaks, data and model poisoning, agent/tool abuse, supply chain, RAG and parser attacks, and more), guardrails engineering, production AI security, defenses, and curated links to papers, frameworks and practice ranges. |
| [`academy.html`](academy.html) | **AI Security Academy**: a learning path of five units and eighteen levels. Each level has Learn, Watch, Practice and Checkpoint sections, with quizzes that unlock the next level. Unit content lives in [`academy/`](academy/), and each level's Jupyter notebook is in [`academy/notebooks/`](academy/notebooks/). |
| [`attack-range.html`](attack-range.html) | **AI Attack Range**: an interactive lab UI. Work through modules step by step (including Modules 17 to 22: guardrails, production security, agent autonomy, RAG access control, poisoning and the capstone), read the theory, then try the matching lab. |
| [`ai-tprm.html`](ai-tprm.html) | **AI Third-Party Risk Management**: a guide and toolkit for assessing AI vendors and models. |

All pages are single HTML files with inline CSS and JS (the Academy also loads `academy/unit-*.js`). There is no build step.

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

Typical setup for a lab:

```bash
cd secure-rag-lab
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
pytest
```

See each lab's README for its attacks, defences and exercises.

## Other material

- [`research/`](research/): research briefs with sources (agents, guardrails, production, RAG poisoning).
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
