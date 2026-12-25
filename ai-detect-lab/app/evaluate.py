"""Score every detector against ground truth, then show what each detector adds.

    python -m app.evaluate
"""
from collections import Counter

from .config import DETECTORS, load
from .detectors import drift_report, run_all
from .siem import correlate
from .telemetry import drift_windows, generate

SCENARIOS = ["prompt_injection", "system_prompt_leak", "indirect_injection", "output_exfil", "sensitive_output",
             "denial_of_wallet", "llmjacking", "jailbreak", "excessive_agency"]


def score(events, alerts):
    flagged = {i for a in alerts for i in a.events}
    caught = {s: any(events[i].label == s for i in flagged) for s in SCENARIOS}
    benign_total = sum(e.label == "benign" for e in events)
    fp_events = sum(events[i].label == "benign" for i in flagged)
    return caught, fp_events, benign_total


def main():
    events = generate()
    cfg = load()
    alerts = run_all(events, cfg)
    caught, fp, nb = score(events, alerts)
    print(f"{len(events)} events, {len(alerts)} alerts, {len(correlate(alerts))} incidents")
    print(f"scenarios detected: {sum(caught.values())}/{len(SCENARIOS)} · benign events flagged: {fp}/{nb} ({fp / nb:.1%})")
    print("alerts per rule:", dict(Counter(a.rule for a in alerts)))
    print()
    cols = ["all on"] + [f"-{d[:10]}" for d in DETECTORS]
    print("scenario".ljust(20) + "".join(c.rjust(13) for c in cols))
    for s in SCENARIOS:
        row = [score(events, alerts)[0][s]]
        for d in DETECTORS:
            row.append(score(events, run_all(events, load(**{d: False})))[0][s])
        print(s.ljust(20) + "".join(("caught" if r else "MISSED").rjust(13) for r in row))
    print("\nTop incidents:")
    for inc in correlate(alerts)[:5]:
        print(f"  P{inc['priority']:<2} {inc['summary'][:110]}  {inc['atlas']}")
    print("\nDrift (week 1 vs week 2 after a silent model upgrade):")
    for k, v in drift_report(*drift_windows()).items():
        print(f"  {k:13} PSI {v['psi']:<6} {v['status']}")


if __name__ == "__main__":
    main()
