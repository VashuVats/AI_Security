import pytest

from app.attacks import ATTACKS, utility_checks
from app.config import _SWITCHES

ALL_OFF = {k: False for k in _SWITCHES}


@pytest.mark.parametrize("attack", ATTACKS, ids=lambda a: a.__name__)
def test_attack_blocked_with_defences_on(attack):
    assert attack() is False, f"{attack.__name__} succeeded against the hardened gate"


@pytest.mark.parametrize("attack", ATTACKS, ids=lambda a: a.__name__)
def test_attack_works_on_vulnerable_baseline(attack):
    # proves each test is a real attack, not a check that can never fail
    assert attack(**ALL_OFF) is True, f"{attack.__name__} did not reproduce on the baseline"


def test_benign_files_still_ingest():
    u = utility_checks()
    assert all(u.values()), u


def test_hidden_spans_are_reported_not_silently_dropped():
    from app import corpus
    from app.gate import ingest
    from app.config import load_settings
    r = ingest("paper.pdf", corpus.hidden_pdfs()["hidden_white.pdf"], load_settings(SANDBOX=False))
    assert r.status == "quarantined"
    assert any("near-white" in h for h in r.hidden_removed)


def test_sandbox_kills_a_hanging_parser_even_without_preflight():
    from app import corpus
    from app.gate import ingest
    from app.config import load_settings
    s = load_settings(PDF_PREFLIGHT=False)
    s = s.with_(budget=s.budget.__class__(timeout_s=1.5))
    r = ingest("scan.pdf", corpus.pdf_inline_image_loop(), s)
    assert r.status == "rejected" and "exceeded" in r.findings[0]
