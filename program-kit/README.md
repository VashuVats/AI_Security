# program-kit: running an AI security program, maturity, roles and interview prep

> **Deep dive:** [DEEP_DIVE.md](DEEP_DIVE.md) runs this lab as a realistic engagement, with a guided walkthrough, six graded challenges (bronze, silver, gold; 100 points with time estimates), a scoring band, a write-up rubric and instructor notes.

**Hands-on kit for:** Academy Level 31 (Career and the AI security program), the Field Manual's
*Running an AI security program* section, and Attack Range Module 29.

The other labs teach you to do the work. This kit is for the two jobs around it: getting hired into
AI security, and running it across an organisation once you are. Everything is small, readable
Python with sample data you replace with your own.

Standard library only.

## Quick start

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python -m pytest -q
python -m app.maturity data/acme-assessment.json        # maturity score and a prioritised roadmap
python -m app.program data/acme-inventory.json          # KPIs, staffing heuristic, board report
python -m app.roles "AI red teamer" 8 9 10 11 14        # what you still need for a role
python -m app.interview "ML platform / MLSecOps engineer"
```

## What's inside

| Module | What it does |
|---|---|
| `app/maturity.py` | 8 domains × 5 levels (governance, inventory, secure design, testing, detection and response, supply chain, data and privacy, people), weighted score, roadmap ranked by weight × gap ÷ effort, and a crosswalk to NIST AI RMF, ISO/IEC 42001 and OWASP AIMA domains (our reading, not an official mapping) |
| `app/program.py` | coverage KPIs from an AI inventory, mean time to close critical/high AI findings, a staffing *heuristic*, and a one-page quarterly board report |
| `app/roles.py` | eight roles that hire today (AI security engineer, AI red teamer, MLSecOps, AI detection and response, AI GRC, architect, researcher, head of AI security): what they do, where people come from, the Academy levels and labs that prepare you, the portfolio artefact that gets interviews, and the interview topics |
| `app/interview.py` | 21 questions tagged by role and level, each with the key points a strong answer covers, and a scorer that tells you which points you missed |
| `templates/` | program charter with RACI, minimum standard by risk tier, intake form with a tiering rule, first-90-days plan, resume bullets from the labs |

## Sample output

```
Acme Fintech: weighted maturity 1.21 / 4
roadmap (priority = weight x gap / effort):
  1. inventory            priority 3.0   next: inventory with owner, data and risk tier
  2. detection_response   priority 3.0   next: app logs only
  3. testing              priority 2.0   next: red team before launch for tier 1-2
```

## Using it for interviews

1. Pick a role in `app/roles.py`; run the gap command with the levels you've finished.
2. Build the portfolio artefact it names, from the labs it lists. Publish it.
3. Answer every question in `python -m app.interview "<role>"` out loud, write your answer down, and
   score it with `app.interview.score`. Redo the ones under 0.8.
4. Prepare one real CVE walkthrough from `cve-casebook-lab` and one incident from its casebook.

## Using it for a program

Run the maturity assessment honestly with evidence, fill the inventory, and present the board
report and the roadmap together. Reference frameworks to read alongside: NIST AI RMF and its
Playbook, ISO/IEC 42001, OWASP AI Maturity Assessment (AIMA), OWASP SAMM, Google SAIF and the CSA AI
Controls Matrix.
