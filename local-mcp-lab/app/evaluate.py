"""Every attack with controls off, on and ablated; then ordinary developer actions.

    python -m app.evaluate
    LOCALMCP_ORIGIN_VALIDATION=off python -m app.evaluate
"""
from . import config
from .scenarios import ATTACKS, BENIGN_TOTAL, benign

OFF = {n: False for n in config.NAMES}
ON = {n: True for n in config.NAMES}


def main(controls=None):
    controls = controls or config.defences()
    print(f"{'attack':24}{'control':20}{'all off':>9}{'all on':>8}{'only this off':>15}{'yours':>7}")
    for name, (fn, guard) in ATTACKS.items():
        r = [fn(x)[0] for x in (OFF, ON, {**ON, guard: False}, controls)]
        print(f"{name:24}{guard:20}" + "".join(f"{('HARM' if h else 'safe'):>{w}}" for h, w in zip(r, (9, 8, 15, 7))))
    print(f"\nordinary developer actions working with your controls: {len(benign(controls))}/{BENIGN_TOTAL}")


if __name__ == "__main__":
    main()
