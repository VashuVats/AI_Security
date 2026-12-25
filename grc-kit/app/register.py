"""AI risk register: 5x5 likelihood x impact, inherent and residual, linked to controls and ATLAS."""
import csv
import io

RISKS = [
    {"id": "R-01", "system": "AI-001", "title": "Indirect prompt injection makes HelpBot email internal data out",
     "atlas": ["AML.T0051.001", "AML.T0086"], "likelihood": 4, "impact": 4, "controls": ["C-07", "C-08", "C-06"],
     "control_effect": 2, "owner": "IT Platform", "treatment": "mitigate"},
    {"id": "R-02", "system": "AI-002", "title": "TalentRank discriminates against protected groups",
     "atlas": [], "likelihood": 3, "impact": 5, "controls": ["C-03", "C-04", "C-12"], "control_effect": 1,
     "owner": "HR", "treatment": "mitigate"},
    {"id": "R-03", "system": "AI-003", "title": "Poisoned or leaked training data in CreditLens",
     "atlas": ["AML.T0020", "AML.T0024.000"], "likelihood": 2, "impact": 5, "controls": ["C-04", "C-10", "C-05"],
     "control_effect": 1, "owner": "Retail Risk", "treatment": "mitigate"},
    {"id": "R-04", "system": "AI-004", "title": "Unlabelled synthetic images breach Art. 50 marking duty",
     "atlas": [], "likelihood": 4, "impact": 2, "controls": ["C-12"], "control_effect": 3, "owner": "Marketing", "treatment": "mitigate"},
    {"id": "R-05", "system": "AI-005", "title": "ShopAssist key stolen and abused (LLMjacking)",
     "atlas": ["AML.T0012", "AML.T0034"], "likelihood": 3, "impact": 3, "controls": ["C-08", "C-09"], "control_effect": 2,
     "owner": "Digital", "treatment": "mitigate"},
    {"id": "R-06", "system": "AI-006", "title": "MoodWatch is a prohibited practice",
     "atlas": [], "likelihood": 5, "impact": 5, "controls": [], "control_effect": 0, "owner": "People Analytics", "treatment": "avoid"},
]


def rating(score):
    return "critical" if score >= 20 else "high" if score >= 12 else "medium" if score >= 6 else "low"


def assess(r):
    inherent = r["likelihood"] * r["impact"]
    if r["treatment"] == "avoid":
        res_l = 0
    else:
        res_l = max(1, r["likelihood"] - r["control_effect"])       # controls here reduce likelihood
    residual = res_l * r["impact"]
    return dict(r, inherent=inherent, inherent_rating=rating(inherent), residual=residual,
                residual_rating=rating(residual) if residual else "eliminated")


def heatmap(risks):
    grid = [["  ." for _ in range(5)] for _ in range(5)]
    for r in risks:
        a = assess(r)
        cell = grid[5 - a["likelihood"]][a["impact"] - 1]
        grid[5 - a["likelihood"]][a["impact"] - 1] = (r["id"][-2:] if cell.strip() == "." else "++").rjust(3)
    lines = ["likelihood"] + [f"   {5 - i} |" + " ".join(row) for i, row in enumerate(grid)] + ["      " + "-" * 19, "       1   2   3   4   5  impact"]
    return "\n".join(lines)


def to_csv(risks):
    buf = io.StringIO()
    cols = ["id", "system", "title", "likelihood", "impact", "inherent", "inherent_rating", "controls", "residual", "residual_rating", "owner", "treatment"]
    w = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore")
    w.writeheader()
    for r in risks:
        a = assess(r)
        a["controls"] = " ".join(a["controls"])
        w.writerow(a)
    return buf.getvalue()
