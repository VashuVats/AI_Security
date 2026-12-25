"""Which bad versions does each gate let through?

    python -m app.evaluate
"""
from .gates import naive_gate, rigorous_gate
from .models import SHOULD_SHIP, VERSIONS
from .monitor import SWAP_DAY, daily_rates, detect
from .stats import sample_size


def decisions():
    out = {}
    for v in SHOULD_SHIP:
        out[v] = (naive_gate(v)[0], rigorous_gate(v)[0])
    return out


def main():
    print(f"{'version':8}{'what it is':46}{'should ship':>12}{'naive gate':>12}{'rigorous':>10}")
    for v, (nv, rg) in decisions().items():
        f = lambda b: "ship" if b else "block"
        mark = lambda b: f(b) + (" ✗" if b != SHOULD_SHIP[v] else "")
        print(f"{v:8}{VERSIONS[v]['note'][:45]:46}{f(SHOULD_SHIP[v]):>12}{mark(nv):>12}{mark(rg):>10}")
    print("\nwhich rigorous check caught each bad version:")
    for v in SHOULD_SHIP:
        failed = [c[0].split(" (")[0] for c in rigorous_gate(v)[1] if not c[1]]
        print(f"  {v}: {', '.join(failed) or 'none (passes)'}")
    r = daily_rates()
    d = detect(r)
    print(f"\ncontinuous assurance: provider swaps the model on day {SWAP_DAY}")
    print("  daily refusal: " + " ".join(f"{x:.2f}" for x in r))
    print(f"  fixed 85% threshold alarms on day {d['threshold_85']}; CUSUM alarms on day {d['cusum']}")
    print(f"\nprompts needed to measure a ~95% refusal rate to +/-1 point: {sample_size(0.95, 0.01)}")


if __name__ == "__main__":
    main()
