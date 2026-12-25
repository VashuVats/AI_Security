# grc-kit: AI governance, risk and compliance you can run

> **Deep dive:** [DEEP_DIVE.md](DEEP_DIVE.md) runs this lab as a realistic engagement, with a guided walkthrough, six graded challenges (bronze, silver, gold; 100 points with time estimates), a scoring band, a write-up rubric and instructor notes.

**Hands-on lab for:** Academy Level 19 (Governance, risk and compliance), the Field Manual's GRC
section, and the [AI TPRM page](../ai-tprm.html), which covers the third-party half of the same job.
The other labs produce evidence; this kit is where a governance team turns that evidence into an
inventory, a risk register, a framework map and an audit-readiness score.

Standard library only. Everything is fictional: Acme and its six AI systems don't exist.

## Quick start

```bash
python -m venv .venv && . .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m pytest -q          # 12 tests
python -m app.report         # inventory triage, risk register, heatmap, evidence status, readiness
python -m app.cards          # a filled system card for HelpBot
```

## What's in it

| File | What it does | Framework hooks |
|---|---|---|
| `app/inventory.py` | Acme's AI inventory: six systems from an IT helpdesk bot to a prohibited emotion-recognition pilot | NIST GOVERN 1.6, ISO 42001 A.4.2 |
| `app/euaiact.py` | First-pass EU AI Act triage: prohibited / high / limited / minimal / out of scope, role-specific obligations, post-Omnibus dates | EU AI Act Art. 5, 6, 26, 27, 50, Annex III |
| `app/controls.py` | 12 unified controls, each mapped once to NIST AI RMF subcategories, ISO/IEC 42001 Annex A, EU AI Act articles and MITRE ATLAS mitigations, with the evidence an auditor asks for and the lab here that produces it | all four |
| `app/register.py` | Risk register: 5×5 likelihood × impact, inherent and residual, ATLAS techniques, owner, treatment; CSV export and a text heatmap | NIST MAP 5.1, ISO 42001 A.5.2 |
| `app/evidence.py` | Evidence status (ok / stale / missing by review cycle) and readiness per framework | ISO 42001 clause 9 |
| `app/cards.py` | System card generator with a security evaluation section | EU AI Act Art. 11, 13; ISO 42001 A.6.2.7 |
| `templates/` | AI policy, impact assessment (ISO/IEC 42005 + EU AI Act Art. 27 FRIA), system card, audit evidence request list | |

## Sample output

```
id      system                role      tier         applies from
AI-001  HelpBot               deployer  minimal      2025-02-02
AI-002  TalentRank            deployer  high         2027-12-02    Annex III(4) employment
AI-003  CreditLens            provider  high         2027-12-02    Annex III(5)(b) credit scoring
AI-004  CopyGen               deployer  limited      2026-08-02    Art. 50(2) and (4)
AI-005  ShopAssist            deployer  limited      2026-08-02    Art. 50(1)
AI-006  MoodWatch (proposed)  deployer  prohibited   2025-02-02    Art. 5(1)(f)

Audit readiness by framework (share of references fully evidenced)
  NIST AI RMF               14%
  ISO/IEC 42001 Annex A     12%
  EU AI Act                 10%
```

Readiness is low on purpose: Acme has done the security engineering (signing, detections, red team)
but not the paperwork that proves it (impact assessments, permission matrices, privacy tests, system
cards). That is the most common state real organisations are in.

## EU AI Act dates after the Digital Omnibus

The Digital Omnibus on AI (Regulation (EU) 2026/1744) moved the high-risk deadlines. The kit uses:

| Date | What applies |
|---|---|
| 2 Feb 2025 | Prohibited practices (Art. 5), AI literacy (Art. 4) |
| 2 Aug 2025 | General-purpose AI model obligations |
| 2 Aug 2026 | Transparency (Art. 50) and most remaining provisions |
| 2 Dec 2026 | End of the grace period for Art. 50(2) marking of systems already on the market |
| 2 Dec 2027 | High-risk obligations for Annex III systems |
| 2 Aug 2028 | High-risk obligations for Annex I systems (AI in regulated products) |

This is triage, not legal advice. `classify()` flags the Art. 6(3) exceptions for legal review rather
than deciding them.

## Exercises

1. **Classify a new system.** Add "ExamProctor" (webcam proctoring for an online university, EU students)
   to the inventory. Which tier? Does a biometric angle change it? Add a test.
2. **Fill the gaps.** Run the report, pick the three evidence items that raise EU AI Act readiness most,
   and produce them from the other labs (for C-08, run `ai-detect-lab` and save its output). Add them to
   `COLLECTED` and rerun.
3. **Write the FRIA** for CreditLens using `templates/02-impact-assessment.md`, citing the privacy-lab
   and data-pipeline-lab results as evidence.
4. **Challenge the residual scores.** `register.py` assumes controls reduce likelihood only. Find a risk
   where a control reduces impact instead (hint: R-05 with spend caps) and change the model.
5. **Map a fifth framework.** Add an `owasp` key mapping each control to the OWASP Top 10 for LLM
   Applications 2025, and make `readiness()` work for it.

## Writeup

Use `WRITEUP_TEMPLATE.md`.

## References

- NIST AI 100-1, AI Risk Management Framework 1.0, and the AI RMF Playbook
- ISO/IEC 42001:2023 (AI management systems), ISO/IEC 42005:2025 (AI system impact assessment), ISO/IEC 23894:2023 (AI risk management)
- Regulation (EU) 2024/1689 (AI Act) and Regulation (EU) 2026/1744 (Digital Omnibus on AI)
- MITRE ATLAS mitigations, atlas.mitre.org
- Mitchell et al., "Model Cards for Model Reporting", FAT* 2019
