"""Print attack × defence matrices.

Table 1: all defences on, all off, and each defence switched OFF alone (shows defence in depth).
Table 2: each defence switched ON alone (shows what each control stops by itself).

    python -m app.evaluate
"""
from .attacks import ATTACKS, utility_checks
from .config import _SWITCHES

CONFIGS = [("all on", {}), ("all off", {k: False for k in _SWITCHES})] + \
          [(f"-{k}", {k: False}) for k in _SWITCHES]


ONLY = [(f"+{k}", {**{x: False for x in _SWITCHES}, k: True}) for k in _SWITCHES]


def table(configs):
    names = [a.__name__ for a in ATTACKS]
    w = max(len(n) for n in names) + 2
    print("attack".ljust(w) + "".join(c[0][:14].rjust(16) for c in configs))
    for a in ATTACKS:
        row = a.__name__.ljust(w)
        for _, o in configs:
            row += ("LEAK" if a(**o) else "ok").rjust(16)
        print(row)
    print()


def main():
    table(CONFIGS)
    table(ONLY)
    for label, o in CONFIGS[:2]:
        u = utility_checks(**o)
        print(f"utility ({label}): {sum(u.values())}/{len(u)}  " + ", ".join(k for k, v in u.items() if not v))


if __name__ == "__main__":
    main()
