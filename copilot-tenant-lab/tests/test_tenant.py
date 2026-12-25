import pytest

from app import config
from app.scenarios import ATTACKS, BENIGN_TOTAL, _tenant, audit, benign, discover_shadow_ai

OFF = {n: False for n in config.NAMES}
ON = {n: True for n in config.NAMES}


@pytest.mark.parametrize("name", list(ATTACKS))
def test_leak_happens_as_found(name):
    assert ATTACKS[name][0](OFF)[0]


@pytest.mark.parametrize("name", list(ATTACKS))
def test_leak_closed_with_fixes(name):
    assert not ATTACKS[name][0](ON)[0]


@pytest.mark.parametrize("name", list(ATTACKS))
def test_each_fix_is_necessary(name):
    fn, guard = ATTACKS[name]
    assert fn({**ON, guard: False})[0]


@pytest.mark.parametrize("controls", [ON, OFF])
def test_ordinary_jobs_unaffected(controls):
    assert len(benign(controls)) == BENIGN_TOTAL


def test_audit_finds_every_category_then_nothing():
    areas = {a for _, a, _ in audit(_tenant(OFF), OFF)}
    assert areas == {"oversharing", "AI-DSPM", "trusted URLs", "agent configuration", "connector", "shadow AI"}
    assert audit(_tenant(ON), ON) == []


def test_shadow_ai_discovery_ranks_by_data_out():
    rows = discover_shadow_ai()
    assert rows[0]["host"] == "summarize-pdf.ai" and all(r["host"] != "copilot.acme.example" for r in rows)


def test_labels_alone_do_not_restrict_access():
    # a sensitivity label without a permission change still lets the copilot answer
    t = _tenant(OFF)
    assert any(d.label for d in t.docs) and ATTACKS["oversharing_search"][0](OFF)[0]
