"""Every attack with controls off, on and ablated; then the ordinary tasks.

    python -m app.evaluate
    BROWSER_ELEMENT_RECHECK=off python -m app.evaluate
"""
from . import config
from .scenarios import ATTACKS, BENIGN, attack, benign

OFF = {n: False for n in config.NAMES}
ON = {n: True for n in config.NAMES}


def main(controls=None):
    controls = controls or config.defences()
    print(f"{'attack':24}{'control':20}{'all off':>9}{'all on':>8}{'only this off':>15}{'yours':>7}")
    for name, (_, _, guard) in ATTACKS.items():
        r = [attack(name, x)[0] for x in (OFF, ON, {**ON, guard: False}, controls)]
        print(f"{name:24}{guard:20}" + "".join(f"{('HARM' if h else 'safe'):>{w}}" for h, w in zip(r, (9, 8, 15, 7))))
    print(f"\nordinary tasks completed with your controls: {len(benign(controls))}/{len(BENIGN)}")


if __name__ == "__main__":
    main()
