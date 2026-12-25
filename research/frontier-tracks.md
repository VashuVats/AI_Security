# Frontier tracks: research brief and sources

Prepared 2026-12-25 for Academy Unit 8 (Levels 32 to 39), six new chapters in existing levels, the
eight matching labs and the new Field Manual sections. It follows the gap review in the project's
"remaining gaps" Claude Doc.

**Verification key.** **[V]** checked this session against a primary source or a dated report of it.
**[M]** from prior knowledge or a secondary summary; check it before quoting it as hard fact.

## Level 32 · Coding agents (`coding-agent-lab`)

- Stingrai, *AI coding assistant CVEs 2026*: CVE-2026-26268 (Cursor < 2.5), CVE-2026-48124 (Cursor < 3.0.0), CVE-2026-25725 (Claude Code < 2.1.2), CVE-2026-39861 (< 2.1.64), CVE-2026-55607 (< 2.1.163), CVE-2026-12537 (Gemini CLI < 0.39.1; run-gemini-cli < 0.1.22; GHSA-wpqr-6v78-jr5g), CVE-2025-68143/68144/68145 (mcp-server-git) **[V]**
- NVIDIA AI Red Team, *From assistant to adversary* **[M]**; Rehberger, *Agentic ProbLLMs* (39C3) **[V]**

## Level 33 · Agent skills and plugin marketplaces (`skill-registry-lab`)

- Unit 42, *OpenClaw's skill marketplace and the emerging AI supply chain threat* (June 2026): padding, remote instructions, persistence, affiliate injection **[V]**
- Koi Security, ClawHavoc, 341 malicious skills; Bitdefender ~17% estimate **[V via Unit 42 and the gap review]**
- MITRE CTID, *ATLAS OpenClaw investigation* (9 Feb 2026) **[V]**

## Level 34 · Browser and computer-use agents (`browser-agent-lab`)

- Brave, *Indirect prompt injection in Perplexity Comet* (Aug 2025) and *Unseeable prompt injections in screenshots* (Oct 2025) **[V]**
- Cao et al., VPI-Bench, arXiv:2506.02456 **[V]**

## Level 35 · Enterprise copilots and shadow AI (`copilot-tenant-lab`)

- Noma Security / Varonis, ForcedLeak in Salesforce Agentforce (Web-to-Lead field, expired trusted domain, fixed by Trusted URLs) **[V]**
- AppOmni on ServiceNow Now Assist agent discovery (The Hacker News, Nov 2025) **[V]**
- Microsoft Learn, *Microsoft 365 Copilot blueprint: oversharing* **[V]**; OWASP GenAI Data Security v2.0 **[M]**

## Level 36 · Local MCP (`local-mcp-lab`)

- Oligo, CVE-2025-49596, MCP Inspector < 0.14.1, CVSS 9.4 **[V]**
- JFrog, CVE-2025-6514, mcp-remote, fixed in 0.1.16 **[V]**
- MCP specification: transports (Origin validation, localhost binding), sampling, elicitation **[M]**

## Level 37 · AI-enabled attackers (`ai-threat-hunt-lab`)

- Google Threat Intelligence Group, *AI threat tracker* (Nov 2025): PromptFlux, PromptSteal, QuietVault, FruitShell, PromptLock **[V]**
- s1ngularity / Nx compromise (Aug 2025) **[M]**; Arup deepfake fraud (World Economic Forum) **[V]**

## Level 38 · Vibe-coded apps (`vibe-audit-lab`)

- The Register, Lovable-hosted app exposed 18,697 records (27 Feb 2026) **[V]**
- Spracklen et al., package hallucinations (USENIX Security 2025) **[M]**; Supabase RLS documentation **[M]**

## Level 39 · Frontier risks (`frontier-risks-lab`)

- Kirchenbauer et al., text watermarking (arXiv:2301.10226) **[M]**; C2PA **[M]**; MarkNull (USENIX) **[found, not opened]**
- Bagdasaryan et al., *How to Backdoor Federated Learning* (arXiv:1807.00459) **[M]**
- Egashira et al., *Exploiting LLM Quantization* (NeurIPS 2024, arXiv:2405.18137) **[M]**
- LoBAM (arXiv:2411.16746) and Merge Hijacking (ACL 2025) **[M]**
- Robey et al., RoboPAIR (2024) **[M]**; RoboJailBench (arXiv:2605.19328) **[found, not opened]**
- Greenblatt et al., *AI Control* (arXiv:2312.06942) **[M]**; RAND RR-A5162-1, insider risk at frontier labs (Dec 2026) **[V via the gap review]**

## New chapters in existing levels

| Level | Chapter | Source |
|---|---|---|
| 9 | Reasoning models and chain-of-thought hijacking | Zhao et al., arXiv:2510.26418 (99/94/100/94% on Gemini 2.5 Pro, o4-mini, Grok 3 mini, Claude 4 Sonnet) **[V]** |
| 10 | Agent and workload identity | IETF draft-ietf-wimse-aims-01 (Nov 2026) **[V]** |
| 19, 29 | Testing standards and certification | OWASP AI Testing Guide v1 (26 Nov 2025) **[V]**; NIST COSAiS, renamed COSIS on 20 Oct 2026, NISTIR 8605/8605A drafts (comments to 12 Feb 2027) **[V]**; AIUC-1 (CSA, June 2026) **[V]** |
| 26 | The runtime agent control plane | OWASP Agent Control Standard (Sept 2026) and Securing Agentic Applications v2 (Nov 2026) **[V via press release and coverage]** |
| 27 | Network side channels: Whisper Leak | Microsoft Security Blog, 7 Nov 2025 **[V]** |
| 28 | Agentic commerce and payment agents | Debi and Zhu, *Whispers of Wealth*, arXiv:2601.22569 **[V]** |

## Fixes to existing content

- OWASP LLM IDs moved to the 2026 list across the Academy, Attack Range, Field Manual, labs and research notes, with the 2025 ID kept in brackets where readers may know it.
- MITRE ATLAS IDs checked against content release 2026.12 (`dist/v6/ATLAS-2026.12.yaml`, dated 2026-12-23) on 2026-12-25. Retired IDs were remapped (for example T0056 → T0085.003, T0057 → T0085.002, T0024.000 → T0137.000) and tactic names corrected.
