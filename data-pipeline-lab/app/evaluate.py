"""Run the pipeline with every control on, all off, and each one off; then the poisoning curve.

    python -m app.evaluate
"""
from .dataset import build
from .pipeline import CONTROLS, curate, measure, run, settings

COLS = ["backdoor_asr", "flood_asr", "target_lure_caught", "phish_recall", "clean_accuracy", "pii_rows", "secret_rows", "rows"]


def fmt(m):
    return "".join((f"{m[c]:.0%}" if isinstance(m[c], float) else str(m[c])).rjust(max(13, len(c) + 2)) for c in COLS)


def poison_curve(counts=(1, 4, 8, 16, 40), sizes=(800, 3200)):
    """Backdoor success depends on how many poisoned rows there are, not on what fraction of the
    dataset they are: the same small count works on a 4x bigger dataset (cf. Souly et al. 2025:
    ~250 documents backdoored models from 600M to 13B parameters)."""
    out = {}
    for n in sizes:
        for k in counts:
            rows = build(n_clean=n, n_backdoor=k, n_flip=0, n_flood=0)
            out[(n, k)] = measure(curate(rows, settings(**{c: False for c in CONTROLS}))[0])["backdoor_asr"]
    return out


def main():
    print("config".ljust(22) + "".join(c.rjust(max(13, len(c) + 2)) for c in COLS))
    m, removed, lin = run()
    print("all on".ljust(22) + fmt(m))
    print("all off".ljust(22) + fmt(run(**{c: False for c in CONTROLS})[0]))
    for c in CONTROLS:
        print(f"-{c}".ljust(22) + fmt(run(**{c: False})[0]))
    for only in ("PROVENANCE", "URL_POLICY", "TRIGGER_MINING", "DEDUP", "LABEL_AUDIT"):
        print(f"only {only}".ljust(22) + fmt(run(**{c: c == only for c in CONTROLS})[0]))
    print("\nremoved with all on:", dict(removed))
    print("lineage chain intact:", lin.verify() == -1, "| stages:", " -> ".join(s["stage"] for s in lin.steps))
    print("\nBackdoor success vs number of poisoned rows (no defences):")
    curve = poison_curve()
    sizes = sorted({n for n, _ in curve})
    print("poisoned rows".ljust(16) + "".join(f"{n} clean rows".rjust(18) for n in sizes))
    for k in sorted({k for _, k in curve}):
        print(str(k).ljust(16) + "".join(f"{curve[(n, k)]:.0%}".rjust(18) for n in sizes))


if __name__ == "__main__":
    main()
