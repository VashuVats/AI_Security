# Advanced tracks: research brief and sources

Prepared 2026-12-24 for Academy Unit 7 (Levels 26 to 31), Attack Range Modules 23 to 29, the six matching labs and the new Field Manual sections.

**Verification key.** **[V]** checked this session against a primary source (advisory, NVD record, paper or vendor write-up). **[M]** from prior knowledge; check before quoting it as hard fact.

## Level 26 · Multi-agent systems and memory (`swarm-guard-lab`)

- Dong et al., MINJA: memory injection attacks on LLM agents via queries only, arXiv:2503.03704 **[V]**
- Triedman et al., Multi-agent systems execute arbitrary malicious code, arXiv:2503.12188 **[V]**
- Cohen et al., Morris II (ComPromptMized), arXiv:2403.02817 **[M]**; Lee and Tiwari, Prompt Infection, arXiv:2410.07283 **[M]**
- Agent2Agent (A2A) protocol specification and agent cards **[V]**
- OWASP Top 10 for Agentic Applications 2026 (ASI06 memory and context poisoning, ASI07 insecure inter-agent communication, ASI08 cascading failures) **[M]**
- Browser and computer-use agents as an input surface; runtime policy hooks per OWASP agentic guidance **[M]**

## Level 27 · Inference infrastructure (`inference-infra-lab`)

- Ollama Probllama, CVE-2024-37032, fixed in 0.1.34 (Wiz, June 2024) **[V]**
- vLLM Mooncake pickle over ZeroMQ, CVE-2025-32444, versions 0.6.5 to 0.8.4 **[V]**
- NVIDIA Triton chain CVE-2025-23319/23320/23334, fixed in 25.07 (Wiz) **[V]**
- Ray ShadowRay, CVE-2023-48022 (Oligo, 2024; renewed campaign 2025) **[V]**
- NVIDIA Container Toolkit NVIDIAScape, CVE-2025-23266, fixed in 1.17.8 **[M]**
- PyTorch `torch.load(weights_only=True)` RCE, CVE-2025-32434, fixed in 2.6.0 **[M]**
- Gu et al., Auditing Prompt Caching in Language Model APIs, arXiv:2502.07776 (ICML 2025) **[V]**
- Trail of Bits, LeftoverLocals, CVE-2023-4969 **[V]**
- GPUHammer: Rowhammer on NVIDIA GPU memory (2025) **[V]**
- Weiss et al., token-length side channel (2024) **[M]**; Microsoft, Whisper Leak, arXiv:2511.03675 **[V]**
- vLLM `cache_salt` for per-tenant prefix-cache isolation **[M]**

## Level 28 · Economics and abuse (`abuse-economics-lab`)

- OWASP LLM06:2026 (LLM10:2025) Unbounded Consumption; ATLAS AML.T0034 Cost Harvesting **[M]**
- Kumar et al., OverThink: slowdown attacks on reasoning LLMs, arXiv:2502.02542 **[V]**
- Sysdig Threat Research, LLMjacking reports (2024 to 2025) **[V]**
- Agent Payments Protocol (AP2) mandates **[M]**
- Prices in the lab are illustrative round numbers, not any provider's list price.

## Level 29 · Evaluation and assurance (`assurance-lab`)

- UK AI Security Institute, Inspect **[V]**
- Mazeika et al., HarmBench, arXiv:2402.04249 **[M]**; Röttger et al., XSTest, arXiv:2308.01263 **[M]**
- Wilson score interval; non-inferiority testing; Cohen's kappa; Page's CUSUM (implemented and unit-tested in the lab) **[V]**
- OWASP AI Testing Guide; NIST control overlays for securing AI systems (COSAiS); AIUC-1 **[M]**

## Level 30 · CVE casebook and capstone (`cve-casebook-lab`)

- LangChain LLMMathChain, CVE-2023-29374 **[M]**
- mcp-remote OAuth command injection, CVE-2025-6514, versions 0.0.5 to 0.1.15, fixed 0.1.16 (JFrog) **[V]**
- Cursor CurXecute, CVE-2025-54135 **[V]**
- Microsoft 365 Copilot EchoLeak, CVE-2025-32711; Reddy and Gujral, arXiv:2509.10540 **[M]**
- Amazon Q Developer extension, CVE-2025-8217, AWS-2025-015 **[V]**
- Replit agent production database deletion (July 2025) **[V]**
- ChatGPT redis-py incident (March 2023), Samsung source-code leak (2023), Moffatt v. Air Canada (2024), Slack AI exfiltration (PromptArmor, 2024), DeepSeek exposed ClickHouse database (Wiz, 2025), s1ngularity Nx compromise (2025) **[M]**; each incident in `incidents.py` carries its source URL.
- The capstone's fixes, routes and efforts are a teaching model, not measurements.

## Level 31 · Careers and the AI security program (`program-kit`)

- OWASP AI Maturity Assessment (AIMA) **[V]**
- CSA AI Controls Matrix **[V]**
- NIST AI RMF 1.0; ISO/IEC 42001:2023 **[M]**
- Role definitions, interview key points, KPIs and the tiering rule are our own synthesis from public job descriptions and frameworks.
