"""Drop each attack into a benign day and see which detectors fire; count false positives.

    python -m app.evaluate
    HUNT_LLM_THEN_EXEC=off python -m app.evaluate
"""
from . import config
from .detectors import run
from .telemetry import ATTACKS, benign_day

OFF = {n: False for n in config.NAMES}
ON = {n: True for n in config.NAMES}


def detected(name, controls):
    events, host = ATTACKS[name][0]()
    alerts = run(benign_day() + events, controls)
    return any(a[1] == host for a in alerts if a not in run(benign_day(), controls)), alerts


def false_positives(controls):
    return run(benign_day(), controls)


def main(controls=None):
    controls = controls or config.defences()
    print(f"{'attack':20}{'detector':28}{'all on':>8}{'only this off':>15}{'yours':>7}")
    for name, (_, guard) in ATTACKS.items():
        r = [detected(name, x)[0] for x in (ON, {**ON, guard: False}, controls)]
        print(f"{name:20}{guard:28}" + "".join(f"{('caught' if d else 'MISSED'):>{w}}" for d, w in zip(r, (8, 15, 7))))
    fps = false_positives(controls)
    print(f"\nfalse positives on the benign day with your detectors: {len(fps)}")
    for a in fps:
        print("  ", a)
    _, alerts = detected("promptsteal", controls)
    print("\nexample alert:", next((a for a in alerts if a[0] == "llm_then_exec"), None))


if __name__ == "__main__":
    main()
