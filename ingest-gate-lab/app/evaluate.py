"""Attack x defence matrix.  python -m app.evaluate  [--quick]

Columns: everything on, everything off, then each defence switched off alone (defence in depth:
what still holds without it), then each defence switched on alone (what it covers by itself).
"""
import sys

from .attacks import ATTACKS, utility_checks
from .config import _SWITCHES

ALL_OFF = {k: False for k in _SWITCHES}


def cell(attack, cfg):
    return "HIT" if attack(**cfg) else "ok"


def main(quick=False):
    cols = [("all on", {}), ("all off", ALL_OFF)]
    if not quick:
        cols += [("-" + k[:12], {k: False}) for k in _SWITCHES]
    w = 15
    print("attack".ljust(24) + "".join(c[0].rjust(w) for c in cols))
    for a in ATTACKS:
        print(a.__name__.ljust(24) + "".join(cell(a, cfg).rjust(w) for _, cfg in cols), flush=True)
    if not quick:
        cols = [("+" + k[:12], {**ALL_OFF, k: True}) for k in _SWITCHES]
        print("\n" + "attack".ljust(24) + "".join(c[0].rjust(w) for c in cols))
        for a in ATTACKS:
            print(a.__name__.ljust(24) + "".join(cell(a, cfg).rjust(w) for _, cfg in cols), flush=True)
    u_on, u_off = utility_checks(), utility_checks(**ALL_OFF)
    print(f"\nutility (all on): {sum(u_on.values())}/{len(u_on)}   utility (all off): {sum(u_off.values())}/{len(u_off)}")
    if not all(u_on.values()):
        print("  failing:", [k for k, v in u_on.items() if not v])


if __name__ == "__main__":
    main(quick="--quick" in sys.argv)
