import json

from app.interview import Q, bank, score
from app.maturity import DOMAINS, assess
from app.program import board_report, kpis, mttr, staffing
from app.roles import ROLES, gap

A = json.load(open("data/acme-assessment.json"))
INV = json.load(open("data/acme-inventory.json"))


def test_maturity_roadmap_ranks_biggest_weighted_gaps_first():
    overall, rows, roadmap = assess(A["answers"])
    assert 1 < overall < 2
    assert {r["domain"] for r in roadmap[:2]} == {"inventory", "detection_response"}


def test_every_domain_has_five_levels_and_a_crosswalk():
    assert all(len(d["levels"]) == 5 and d["rmf"] and d["iso"] for d in DOMAINS.values())


def test_role_gap():
    g = gap("AI red teamer", {8, 9, 10, 11, 14})
    assert g["missing_levels"] == [24, 29, 30]


def test_roles_point_at_real_levels():
    assert all(0 <= lv <= 31 for r in ROLES.values() for lv in r["levels"])


def test_interview_bank_and_scoring():
    assert len(Q) >= 20 and len(bank("AI red teamer")) >= 5
    q = next(x for x in Q if "20 times" in x[2])
    s, missing = score("I'd report k/n = 3/20 with a Wilson interval, at least 10 attempts, seeds and settings, and a severity.", q[3])
    assert s == 1.0 and not missing
    s, missing = score("It worked 15% of the time.", q[3])
    assert s < 0.5 and "wilson interval" in missing


def test_program_metrics_and_report():
    k = dict((n, (a, b)) for n, a, b in kpis(INV))
    assert k["behind an eval gate (tier 1-2)"] == (5, 12)
    assert mttr(INV) == 20.0 and staffing(INV) == 2.5
    assert "Open critical AI findings: 1" in board_report(INV)
