"""Attack x defence matrix, ablation and utility.

    python -m app.evaluate
"""
from . import config
from .attacks import ATTACKS, benign

ALL_OFF = {n: False for n in config.NAMES}
ALL_ON = {n: True for n in config.NAMES}


def matrix():
    rows = []
    for name, (fn, guard) in ATTACKS.items():
        off, _ = fn(ALL_OFF)
        on, s = fn(ALL_ON)
        abl, _ = fn({**ALL_ON, guard: False})
        rows.append((name, guard, off, on, abl, s))
    return rows


def main():
    print(f"{'attack':18}{'stopped by':24}{'all off':>9}{'all on':>8}{'only this off':>15}")
    for name, guard, off, on, abl, _ in matrix():
        f = lambda b: "HARM" if b else "safe"
        print(f"{name:18}{guard:24}{f(off):>9}{f(on):>8}{f(abl):>15}")
    good = benign(ALL_ON)
    print(f"\nbenign tasks with every defence on: {len(good)}/6 ({', '.join(good)})")
    print(f"benign tasks with every defence off: {len(benign(ALL_OFF))}/6")
    from .attacks import runaway_autonomy, prompt_infection
    _, s = runaway_autonomy(ALL_OFF)
    _, t = runaway_autonomy(ALL_ON)
    print(f"\nrunaway: {s.steps} steps undefended vs {t.steps} with budgets ({t.events[-1][0]})")
    _, p = prompt_infection(ALL_OFF)
    print(f"prompt infection undefended: agents infected {sorted(p.infected)}, outbox {p.outbox}")


if __name__ == "__main__":
    main()
