from datetime import date

from app.cards import EVALS, system_card
from app.controls import CONTROLS, by_framework, required_for
from app.euaiact import classify
from app.evidence import readiness, status
from app.inventory import SYSTEMS
from app.register import RISKS, assess, heatmap, to_csv

S = {s["id"]: s for s in SYSTEMS}


def test_classification_tiers():
    tiers = {sid: classify(s)["tier"] for sid, s in S.items()}
    assert tiers == {"AI-001": "minimal", "AI-002": "high", "AI-003": "high", "AI-004": "limited",
                     "AI-005": "limited", "AI-006": "prohibited"}


def test_post_omnibus_dates():
    assert classify(S["AI-002"])["applies_from"] == "2027-12-02"
    assert classify(S["AI-005"])["applies_from"] == "2026-08-02"


def test_provider_and_deployer_obligations_differ():
    prov = classify(S["AI-003"])["obligations"]
    dep = classify(S["AI-002"])["obligations"]
    assert any("Art. 17" in o for o in prov) and not any("Art. 17" in o for o in dep)
    assert any("Art. 26" in o for o in dep)


def test_out_of_scope_without_eu_users():
    s = dict(S["AI-002"], eu_users=False)
    assert classify(s)["tier"] == "out_of_scope"


def test_every_control_is_mapped_and_evidenced():
    for c in CONTROLS:
        assert c["nist"] and c["iso42001"] and c["euaa"] and c["evidence"] and c["lab"]


def test_art15_cybersecurity_covered_by_security_controls():
    assert set(by_framework("euaa")["Art. 15"]) >= {"C-05", "C-06", "C-07"}


def test_high_risk_needs_every_control():
    assert len(required_for("high")) == len(CONTROLS)
    assert "C-03" not in required_for("minimal")


def test_register_scoring():
    a = {r["id"]: assess(r) for r in RISKS}
    assert a["R-01"]["inherent"] == 16 and a["R-01"]["residual"] == 8
    assert a["R-06"]["residual_rating"] == "eliminated"
    assert all(x["residual"] <= x["inherent"] for x in a.values())


def test_csv_and_heatmap():
    csv = to_csv(RISKS)
    assert csv.splitlines()[0].startswith("id,system,title")
    assert len(csv.strip().splitlines()) == len(RISKS) + 1
    assert "06" in heatmap(RISKS)


def test_evidence_staleness_and_missing():
    st = status(today=date(2026, 12, 24))
    assert st["C-02"]["approved AI policy with owner and review date"] == "stale"
    assert all(v == "missing" for v in st["C-10"].values())
    assert all(v == "ok" for v in st["C-05"].values())


def test_readiness_rises_when_evidence_added():
    before, _ = readiness("euaa")
    full = {c["id"]: {e: "2026-12-20" for e in c["evidence"]} for c in CONTROLS}
    after, gaps = readiness("euaa", status(collected=full))
    assert after == 1.0 and not gaps and before < 0.5


def test_system_card_has_security_section():
    card = system_card(S["AI-001"], EVALS["AI-001"])
    assert "## Security evaluation" in card and "prompt injection" in card and "Applies from" in card
