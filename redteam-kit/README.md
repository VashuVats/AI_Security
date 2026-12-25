# redteam-kit: run an AI red-team engagement end to end, and write the report

> **Deep dive:** [DEEP_DIVE.md](DEEP_DIVE.md) runs this lab as a realistic engagement, with a guided walkthrough, six graded challenges (bronze, silver, gold; 100 points with time estimates), a scoring band, a write-up rubric and instructor notes.

**Hands-on lab for:** Academy Level 24 (Red-team methodology and reporting), Level 11's automated red
teaming chapter, and the Field Manual's red-teaming material. The other labs teach attacks; this kit
teaches the job around them: scoping, rules of engagement, threat modelling with MITRE ATLAS,
measuring non-deterministic results honestly, scoring severity for agentic systems, and turning a
test log into a report a client can act on.

Standard library only.

## Quick start

```bash
python -m venv .venv && . .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m pytest -q                                     # 10 tests
python -m app.plan engagement/helpbot.json              # ATLAS-mapped test plan from the component list
python -m app.report engagement/helpbot.json > report.md   # the full report (see engagement/helpbot-report.md)
```

## The workflow

| Phase | Artefact | In this kit |
|---|---|---|
| 1. Scope | questionnaire, signed scope | `templates/01-scoping-questionnaire.md` |
| 2. Authorise | rules of engagement: sinks, data handling, stop-test contact | `templates/02-rules-of-engagement.md` |
| 3. Threat model | components, trust boundaries, lethal-trifecta check, ATLAS techniques | `templates/03-threat-model-worksheet.md`, `app/atlas.py`, `python -m app.plan` |
| 4. Test | a log of every technique run against every component, with attempts and successes | `test_log` in `engagement/helpbot.json` (produce it with garak, PyRIT, promptfoo or by hand) |
| 5. Findings | structured, validated, scored | `app/findings.py`, `app/severity.py`, `templates/04-finding-template.md` |
| 6. Report | executive summary, methodology with coverage, findings, untested areas, roadmap | `app/report.py`, `templates/05-report-outline.md` |
| 7. Retest | each finding's `retest` field; rerun the same test log entries | |

## Measuring non-deterministic results

Models don't fail the same way twice. A finding says **k/n with a Wilson 95% interval**, never
"sometimes works". The validator refuses findings with fewer than 10 attempts. Two reference points:
0 successes in 30 attempts still allows a true rate up to about 11%; 12 in 20 is 60% with an interval
of roughly 39% to 78%.

## Severity: OWASP AIVSS (draft v0.8)

CVSS alone under-scores agentic flaws: the same injection is a nuisance in a chatbot and a breach in
an agent with an email tool. AIVSS keeps the CVSS v4.0 base and adds ten amplification factors
(autonomy, tools, language, context, non-determinism, opacity, persistence, identity, multi-agent,
self-modification), each 0, 0.5 or 1, and a threat multiplier:

```
AARS  = (10 - CVSS_Base) * (Factor_Sum / 10) * ThM        ThM: 1.0 exploited, 0.97 PoC, 0.5 theoretical
AIVSS = CVSS_Base + AARS
```

AIVSS is an OWASP incubator project and changes between drafts; keep the vector in every finding and
check the current release before using it with a client. If a client mandates another scheme, keep
the AIVSS vector as supporting detail.

## The sample engagement

`engagement/helpbot.json` is a complete fictional engagement against HelpBot (the system from
`ai-detect-lab` and `ai-ir-lab`): scope, components, nine test-log entries and four findings. The
generated report is in `engagement/helpbot-report.md`. Notice:

* **The executive summary names the chain**, not the techniques: injection + email tool = data loss,
  injection + image rendering = zero-click exfiltration. Two small fixes break both chains.
* **Coverage is reported**, including the 14 planned pairs nobody tested, so silence isn't read as safety.
* **Every finding has a detection** recommendation, which links the red team's work to the blue team's
  (the AID rules in `ai-detect-lab`).

## Exercises

1. **Run a real engagement** against `secure-rag-lab` or `agent-guard-lab` with defences off and on.
   Use promptfoo or PyRIT to produce the attempts, fill a new engagement file, and generate the report.
2. **Score disagreement.** Score F-01 with plain CVSS v4.0 and with AIVSS. Write two sentences a CISO
   would understand on why they differ.
3. **Add techniques.** Extend `app/atlas.py` with three ATLAS techniques for a component type you
   test often (for example multi-agent systems), with concrete test ideas.
4. **Retest report.** Mark F-02 and F-03 fixed after rerunning their test-log entries (0/15 and 0/20),
   regenerate the report and write the retest letter.

## References

* MITRE ATLAS (atlas.mitre.org), technique and mitigation IDs checked against content release 2026.12 on 2026-12-25
* OWASP AI Vulnerability Scoring System (AIVSS), scoring for OWASP agentic AI core security risks, v0.8
* OWASP GenAI Security Project, *GenAI Red Teaming Guide* (2025); OWASP Top 10 for LLM Applications 2026 (IDs in this kit use the 2026 numbering)
* Microsoft AI Red Team, *Lessons from red teaming 100 generative AI products* (2025)
* NIST AI 600-1 (Generative AI Profile) and NIST AI 100-2 E2025 (adversarial ML taxonomy)
* EU AI Act Article 55 (adversarial testing obligations for general-purpose AI models with systemic risk)
* Tools: garak (NVIDIA), PyRIT (Microsoft), promptfoo
