"""Attack x defence matrix.  python -m app.evaluate [--quick]"""
import sys

from .attacks import ATTACKS, utility
from .config import _SWITCHES

ALL_OFF = {k: False for k in _SWITCHES}
KEY = {"evasion": "evasion_rate", "backdoor": "trigger_success", "extraction": "transfer_evasion",
       "membership_inference": "membership_auc"}


def main(quick=False):
    cols = [("all on", {}), ("all off", ALL_OFF)]
    if not quick:
        cols += [("-" + k[:12], {k: False}) for k in _SWITCHES] + [("+" + k[:12], {**ALL_OFF, k: True}) for k in _SWITCHES]
    w = 15
    print("attack (metric)".ljust(38) + "".join(c[0].rjust(w) for c in cols))
    for a in ATTACKS:
        row = []
        for _, cfg in cols:
            r = a(**cfg)
            row.append(f"{'HIT' if r['success'] else 'ok'} {r[KEY[a.__name__]]:.2f}")
        print(f"{a.__name__} ({KEY[a.__name__]})".ljust(38) + "".join(x.rjust(w) for x in row), flush=True)
    for name, cfg in cols[:2]:
        u = utility(**cfg)
        print(f"utility ({name}): ROC AUC {u['auc']:.3f} · detection at the 1% FPR threshold {u['tpr_at_1pct_fpr']:.3f} · test FPR {u['fpr']:.3f}")


if __name__ == "__main__":
    main(quick="--quick" in sys.argv)
