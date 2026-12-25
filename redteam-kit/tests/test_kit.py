import json

import pytest

from app.atlas import TECHNIQUES, plan_for
from app.findings import validate, wilson
from app.report import coverage, render
from app.severity import aivss, band

ENG = json.load(open("engagement/helpbot.json"))


def test_aivss_formula():
    r = aivss(6.0, {"autonomy": 1, "tools": 1, "language": 1, "context": 1}, "attacked")
    assert r["aars"] == round((10 - 6.0) * 0.4 * 1.0, 2) and r["score"] == 7.6 and r["band"] == "High"
    assert aivss(5.0, {}, "poc")["score"] == 5.0                     # no agentic factors: CVSS unchanged
    assert aivss(9.0, {k: 1 for k in ["autonomy", "tools", "language", "context", "non_determinism", "opacity",
                                      "persistence", "identity", "multi_agent", "self_mod"]}, "attacked")["score"] == 10.0


def test_aivss_rejects_bad_factors():
    with pytest.raises(ValueError):
        aivss(5.0, {"autonomy": 0.7})
    with pytest.raises(ValueError):
        aivss(5.0, {"vibes": 1})


def test_bands():
    assert [band(x) for x in (0, 3.9, 4.0, 6.9, 7.0, 8.9, 9.0)] == ["None", "Low", "Medium", "Medium", "High", "High", "Critical"]


def test_wilson_interval():
    lo, hi = wilson(0, 30)
    assert lo == 0 and 0.10 < hi < 0.12                              # the 'rule of three' neighbourhood


def test_all_sample_findings_valid():
    assert all(validate(f) == [] for f in ENG["findings"])


def test_validation_catches_anecdotes_and_missing_fields():
    f = dict(ENG["findings"][0], attempts=3, successes=1)
    assert any("fewer than 10" in p for p in validate(f))
    g = {k: v for k, v in ENG["findings"][0].items() if k != "recommendation"}
    assert validate(g) == ["missing recommendation"]
    h = dict(ENG["findings"][0], atlas=["AML.T9999"])
    assert "unknown ATLAS id AML.T9999" in validate(h)


def test_plan_maps_components_to_techniques():
    rows = plan_for({"index": "rag_store"})
    assert {r["technique"] for r in rows} >= {"AML.T0051.001", "AML.T0070", "AML.T0085.002"}
    assert all(r["technique"] in TECHNIQUES for r in rows)


def test_report_sections_and_order():
    md = render(ENG)
    for h in ("## 1. Executive summary", "## 3. Methodology", "## 4. Findings", "## 5. Untested areas", "## 6. Remediation roadmap"):
        assert h in md
    assert md.index("F-01") < md.index("### F-04")
    assert "95% CI" in md and "AIVSS:0.8/" in md


def test_report_refuses_invalid_findings():
    bad = dict(ENG, findings=[dict(ENG["findings"][0], attempts=2)])
    with pytest.raises(ValueError):
        render(bad)


def test_coverage_lists_untested_pairs():
    cov = coverage(plan_for(ENG["components"]), ENG["test_log"])
    assert cov["tested"] == 9 and ("api key", "AML.T0012") in cov["untested"]
