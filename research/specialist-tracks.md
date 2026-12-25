# Specialist tracks: research brief and sources

Prepared 2026-12-24 for Academy Unit 6 (Levels 18 to 25), the eight matching labs and the new Field Manual sections.

**Verification key.** **[V]** checked this session against a primary source (the atlas-data repository, the paper or regulation, the video's oEmbed record). **[M]** from prior knowledge; check before quoting it as hard fact.

## Cross-cutting

- MITRE ATLAS technique and mitigation IDs used across the labs come from `mitre-atlas/atlas-data` `ATLAS.yaml` v5.6.0 **[V]**: AML.T0051.000/.001, T0053, T0054, T0056, T0057, T0070, T0077, T0086, T0010, T0012, T0020, T0024.000/.001/.002, T0034; mitigations AML.M0003, M0007, M0008, M0012, M0013, M0014, M0016, M0020, M0021, M0023, M0024, M0026, M0028, M0029, M0030.
- OWASP Top 10 for LLM Applications 2025 (LLM04 Supply Chain, LLM05 Data and Model Poisoning, LLM09 Vector and Embedding Weaknesses) **[M]**.

## Level 18 · Detection and monitoring (`ai-detect-lab`)

- OpenTelemetry GenAI semantic conventions, https://opentelemetry.io/docs/specs/semconv/gen-ai/ **[V]**
- ATLAS AML.M0024 AI Telemetry Logging **[V]**; EU AI Act Art. 12 (logging) and Art. 26(6) (deployer log retention, at least six months) **[M]**
- PSI with quantile bins; thresholds 0.1 / 0.25 are industry convention **[M]**

## Level 19 · Governance, risk and compliance (`grc-kit`)

- Digital Omnibus on AI, Regulation (EU) 2026/1744 **[V]**: Annex III high-risk obligations from 2 Dec 2027; Annex I from 2 Aug 2028; Art. 50 transparency from 2 Aug 2026 with an Art. 50(2) grace period to 2 Dec 2026 for systems already on the market; public authorities to 2 Aug 2030; Art. 4 literacy duty softened.
- Regulation (EU) 2024/1689 Art. 5(1)(f) (workplace emotion recognition), Annex III(4) and (5)(b), Art. 26, 27, 50, 73 **[M]**
- NIST AI RMF 1.0 and Playbook; ISO/IEC 42001:2023 Annex A; ISO/IEC 42005:2025; ISO/IEC 23894:2023 **[M]** (control-to-subcategory mapping in `grc-kit/app/controls.py` is our own crosswalk, not an official one)
- Mitchell et al., Model Cards for Model Reporting, arXiv:1810.03993 **[M]**

## Level 20 · Data and training-pipeline security (`data-pipeline-lab`)

- Souly et al. 2025, about 250 poisoned documents backdoor 600M to 13B models, arXiv:2510.07192 **[V]**
- Carlini et al., Poisoning web-scale training datasets is practical, arXiv:2302.10149 **[M]**
- Tran et al. spectral signatures (arXiv:1811.00636); Chen et al. activation clustering (arXiv:1811.03728); Lee et al. deduplication (arXiv:2107.06499); Gebru et al. datasheets (arXiv:1803.09010) **[M]**
- Verhoeff checksum (Aadhaar) and Luhn (cards) validators implemented and unit-tested in the lab **[V]**

## Level 21 · Supply chain and MLSecOps (`mlsecops-lab`)

- CVE-2025-32434 (torch.load weights_only bypass, torch < 2.6.0); CVE-2024-3568 (transformers < 4.38); CVE-2024-3660 (Keras Lambda) **[V]**
- OpenSSF model signing v1.0 (2025), https://github.com/sigstore/model-transparency **[V]**; SLSA provenance v1.0; in-toto attestations; DSSE PAE **[M]**
- CycloneDX 1.6 ML-BOM **[M]**; JFrog (2024) malicious Hugging Face models; ReversingLabs nullifAI (2025) **[M]**

## Level 22 · RAG security (`rag-shield-lab`)

- OWASP LLM09:2026 (LLM08:2025) **[M]**; Zou et al. PoisonedRAG, arXiv:2402.07867 **[M]**; Morris et al. Vec2Text, arXiv:2310.06816 (92% exact recovery of 32-token inputs) **[M]**

## Level 23 · Privacy and model leakage (`privacy-lab`)

- Carlini et al. LiRA, arXiv:2112.03570; Shokri et al., arXiv:1610.05820; Carlini et al. extraction, arXiv:2012.07805; Secret Sharer, arXiv:1802.08232; Nasr et al., arXiv:2311.17035; Abadi et al. DP-SGD, arXiv:1607.00133 **[M]**
- RDP accountant for the subsampled Gaussian checked against the TF Privacy MNIST tutorial setting (epsilon about 3.0) **[V]**
- EDPB Opinion 28/2024; NIST SP 800-226 **[M]**

## Level 24 · Red-team methodology and reporting (`redteam-kit`)

- OWASP AIVSS draft v0.8: AARS = (10 − CVSS_Base) × (Factor_Sum / 10) × ThM, ten factors of 0 / 0.5 / 1, ThM 1.0 / 0.97 / 0.5 **[V]**. The final step AIVSS = CVSS_Base + AARS is our reading and is not confirmed in the draft; the kit says so.
- Wilson score interval; promptfoo, garak, PyRIT **[M]**

## Level 25 · Incident response for AI (`ai-ir-lab`)

- NIST SP 800-61 Rev. 3 (April 2025); CoSAI AI Incident Response Framework v1.0; OWASP GenAI Incident Response Guide 1.0 **[M]**
- EchoLeak, CVE-2025-32711 **[M]**; CERT-In 6-hour reporting (Directions of 28 April 2022); GDPR Art. 33 72 hours; EU AI Act Art. 73 **[M]**

## Videos (all IDs checked with YouTube oEmbed **[V]**; durations are estimates)

crEyMDJ4Bp0, xOh0PZKNc2I, AmpajhouRMM, w5mpUs29JSI, 2ethDz9KnLk, KtbeMz2UHN0, 65AtNoB3AWE, eC1ZiIxxbjA, vZidTlhxZa8, NXdV8exN4ts, gI0wk1CXlsQ, A_P_9mmTuGA, adCLAhoQhOQ, vkJ1m8x8l1I, YdPyeVvYtzs; reused from earlier units: 1CNxfhMlk-A, UQaNjwLhAmo, RHdiRUIkhRw, 7nN4xzaWyYo, 0oeD2Wf25wY, TEdSDdBO6yw, x4LRXkKuUJs, Y1x51i1936M, u1AKlZJq-zY, l5K4r_TJz_8.
