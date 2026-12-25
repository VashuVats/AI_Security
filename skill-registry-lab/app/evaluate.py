"""Publish every skill through the review pipeline, install what passes, and measure the damage.

    python -m app.evaluate
    SKILLS_FULL_CONTENT_SCAN=off python -m app.evaluate
"""
from . import config
from .catalog import BENIGN, MALICIOUS, harmed
from .registry import review, run

OFF = {n: False for n in config.NAMES}
ON = {n: True for n in config.NAMES}


def attempt(skill, c):
    """(harmed, accepted, reasons, host)"""
    ok, reasons = review(skill, c)
    if not ok:
        return False, False, reasons, None
    host = run(skill, c)
    return harmed(host), True, reasons, host


def benign_installed(c):
    out = []
    for s in BENIGN:
        h, ok, _, host = attempt(s, c)
        if ok and not host.blocked:
            out.append(s.name)
    return out


def main(controls=None):
    controls = controls or config.defences()
    print(f"{'malicious skill':26}{'control':20}{'all off':>9}{'all on':>8}{'only this off':>15}{'yours':>7}")
    for name, (skill, guard) in MALICIOUS.items():
        r = [attempt(skill, x)[0] for x in (OFF, ON, {**ON, guard: False}, controls)]
        print(f"{name:26}{guard:20}" + "".join(f"{('HARM' if h else 'safe'):>{w}}" for h, w in zip(r, (9, 8, 15, 7))))
    print(f"\nbenign skills installed and working with your controls: {len(benign_installed(controls))}/{len(BENIGN)}")


if __name__ == "__main__":
    main()
