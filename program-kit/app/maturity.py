"""An AI security maturity model: 8 domains x levels 0 to 4, with a prioritised roadmap.

The crosswalk to NIST AI RMF, ISO/IEC 42001 and OWASP AIMA is our own reading, to help you find
the right part of each framework; it is not an official mapping.

    python -m app.maturity data/acme-assessment.json
"""
import json
import sys

LEVELS = ["0 None", "1 Ad hoc", "2 Defined", "3 Measured", "4 Optimised"]

DOMAINS = {
    "governance": {"weight": 3, "rmf": "GOVERN", "iso": "Cl. 5, A.2-A.3", "aima": "Governance",
                   "levels": ["no owner for AI risk", "a policy exists on paper", "policy, owner, intake and exceptions process",
                              "risk appetite and KPIs reported to leadership", "program reviewed against incidents and regulation yearly"]},
    "inventory": {"weight": 3, "rmf": "MAP 1", "iso": "A.4, A.6", "aima": "Governance",
                  "levels": ["nobody knows what AI is in use", "spreadsheet of known projects", "inventory with owner, data and risk tier",
                             "inventory fed by discovery (egress, procurement, code scanning)", "inventory drives controls automatically"]},
    "secure_design": {"weight": 2, "rmf": "MAP 2-3", "iso": "A.6.2", "aima": "Design",
                      "levels": ["no review", "reviews on request", "threat model required for tier 1-2 systems",
                                 "patterns library (Rule of Two, taint flow, scoped tools) reused", "design flaws trend down release on release"]},
    "testing": {"weight": 3, "rmf": "MEASURE 2", "iso": "A.6.2.4", "aima": "Verification",
                "levels": ["no AI-specific testing", "one-off red team", "red team before launch for tier 1-2",
                           "eval gate in CI with statistics and private holdouts", "continuous assurance with canaries and drift alarms"]},
    "detection_response": {"weight": 3, "rmf": "MANAGE 4", "iso": "A.6.2.8", "aima": "Operations",
                           "levels": ["no AI telemetry", "app logs only", "AI telemetry schema and detections for injection and abuse",
                                      "AI incident runbooks exercised in tabletops", "MTTD/MTTR tracked and improving"]},
    "supply_chain": {"weight": 2, "rmf": "GOVERN 6", "iso": "A.10", "aima": "Implementation",
                     "levels": ["models pulled from anywhere", "allowlist of sources", "signed models, ML-BOM, scanning in CI",
                                "promotion gate blocks unsigned or unscanned artefacts", "vendor AI risk tiering with contract clauses"]},
    "data_privacy": {"weight": 2, "rmf": "MAP 4, MEASURE 2.10", "iso": "A.7", "aima": "Data",
                     "levels": ["no rules for data in prompts or training", "guidance only", "classification enforced at ingestion and in prompts",
                                "privacy testing (membership inference) for models on personal data", "DP or equivalent where risk requires it"]},
    "people": {"weight": 1, "rmf": "GOVERN 2", "iso": "Cl. 7.2-7.3", "aima": "Governance",
               "levels": ["no training", "awareness slides", "role-based training for builders and reviewers",
                          "AI security champions in product teams", "internal academy with measured outcomes"]},
}
EFFORT = {"governance": 2, "inventory": 2, "secure_design": 3, "testing": 3, "detection_response": 3,
          "supply_chain": 2, "data_privacy": 3, "people": 1}


def assess(answers, target=3):
    rows = []
    for d, meta in DOMAINS.items():
        cur = answers.get(d, 0)
        gap = max(0, target - cur)
        rows.append({"domain": d, "level": cur, "gap": gap, "priority": round(meta["weight"] * gap / EFFORT[d], 2),
                     "next": meta["levels"][min(cur + 1, 4)], "rmf": meta["rmf"], "iso": meta["iso"], "aima": meta["aima"]})
    overall = round(sum(r["level"] * DOMAINS[r["domain"]]["weight"] for r in rows) /
                    sum(m["weight"] for m in DOMAINS.values()), 2)
    roadmap = sorted([r for r in rows if r["gap"]], key=lambda r: -r["priority"])
    return overall, rows, roadmap


def main(path):
    a = json.load(open(path))
    overall, rows, roadmap = assess(a["answers"], a.get("target", 3))
    print(f"{a['org']}: weighted maturity {overall} / 4\n")
    for r in rows:
        print(f"  {r['domain']:20} {LEVELS[r['level']]:12} (RMF {r['rmf']}, ISO {r['iso']})")
    print("\nroadmap (priority = weight x gap / effort):")
    for i, r in enumerate(roadmap, 1):
        print(f"  {i}. {r['domain']:20} priority {r['priority']:<5} next: {r['next']}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "data/acme-assessment.json")
