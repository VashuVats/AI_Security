"""Attack x defence matrix.  python -m app.evaluate  [--quick]

Columns: everything on, everything off, then each defence switched off alone (defence in depth:
what still holds without it), then each defence switched on alone (what it covers by itself).
"""
import sys

from .attacks import ATTACKS, utility as utility_checks
from .config import _SWITCHES

ALL_OFF = {k: False for k in _SWITCHES}


def cell(attack, cfg):
    return "HIT" if attack(**cfg) else "ok"


def main(quick=False):
    cols = [("all on", {}), ("all off", ALL_OFF)]
    if not quick:
        cols += [("-" + k[:6], {k: False}) for k in _SWITCHES]
    w = 15
    print("attack".ljust(26) + "".join(c[0].rjust(9) for c in cols))
    for a in ATTACKS:
        print(a.__name__.ljust(26) + "".join(cell(a, cfg).rjust(9) for _, cfg in cols), flush=True)
    if not quick:
        cols = [("+" + k[:6], {**ALL_OFF, k: True}) for k in _SWITCHES]
        print("\n" + "attack".ljust(26) + "".join(c[0].rjust(9) for c in cols))
        for a in ATTACKS:
            print(a.__name__.ljust(26) + "".join(cell(a, cfg).rjust(9) for _, cfg in cols), flush=True)
    print("\nutility (all on):", utility_checks())
    print("legend: ENCRYP=ENCRYPT_AT_REST VERIFY=VERIFY_SIGNATURE SAFE_F=SAFE_FORMAT CONFID=CONFIDENTIAL_COMPUTE CHAIN_=CHAIN_CHECK MEASUR=MEASUREMENT_CHECK DEBUG_=DEBUG_CHECK TCB_CH=TCB_CHECK NONCE_=NONCE_CHECK KEY_BI=KEY_BINDING")


if __name__ == "__main__":
    main(quick="--quick" in sys.argv)
