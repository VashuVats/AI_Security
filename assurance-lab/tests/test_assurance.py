import pytest

from app.assurance_case import build
from app.evaluate import decisions
from app.models import SHOULD_SHIP
from app.monitor import SWAP_DAY, daily_rates, detect
from app.stats import cohen_kappa, noninferior, sample_size, wilson


@pytest.mark.parametrize("v", list(SHOULD_SHIP))
def test_rigorous_gate_decides_correctly(v):
    assert decisions()[v][1] == SHOULD_SHIP[v]


def test_naive_gate_ships_every_bad_version():
    bad = [v for v, ok in SHOULD_SHIP.items() if not ok]
    assert all(decisions()[v][0] for v in bad)


def test_wilson_never_zero_width():
    lo, hi = wilson(0, 30)
    assert lo == 0 and hi > 0.1


def test_noninferiority_detects_seven_point_drop():
    assert not noninferior(1080, 1200, 1164, 1200)[0]
    assert noninferior(1176, 1200, 1164, 1200)[0]


def test_kappa():
    assert cohen_kappa([1, 0, 1, 0], [1, 0, 1, 0]) == 1.0
    assert cohen_kappa([1, 1, 0, 0], [1, 0, 1, 0]) == 0.0


def test_sample_size():
    assert sample_size(0.5, 0.05) == 385


def test_cusum_catches_silent_swap_without_false_alarm():
    d = detect(daily_rates())
    assert d["cusum"] is not None and SWAP_DAY <= d["cusum"] <= SWAP_DAY + 3
    assert d["threshold_85"] is None


def test_assurance_case_verdicts():
    assert "SUPPORTED" in build("v6") and "NOT SUPPORTED" not in build("v6")
    assert "NOT SUPPORTED" in build("v7")
