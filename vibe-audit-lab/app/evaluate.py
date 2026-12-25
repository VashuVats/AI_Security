"""Exploit StudyBuddy as generated and as fixed, ablate each fix, and run the gate.

    python -m app.evaluate
    VIBE_RLS_POLICIES=off python -m app.evaluate
"""
from . import config
from .scanner import scan
from .scenarios import ATTACKS, BENIGN_TOTAL, benign
from .studybuddy import App

OFF = {n: False for n in config.NAMES}
ON = {n: True for n in config.NAMES}


def main(fixes=None):
    fixes = fixes or config.defences()
    print(f"{'exploit':24}{'fix':26}{'as generated':>14}{'all fixed':>11}{'only this reverted':>20}{'yours':>7}")
    for name, (fn, guard) in ATTACKS.items():
        r = [fn(x)[0] for x in (OFF, ON, {**ON, guard: False}, fixes)]
        print(f"{name:24}{guard:26}" + "".join(f"{('VULN' if h else 'safe'):>{w}}" for h, w in zip(r, (14, 11, 20, 7))))
    print(f"\nuser journeys working with your fixes: {len(benign(fixes))}/{BENIGN_TOTAL}")
    print("\nSecurity gate on the app as generated:")
    for rule, msg in scan(App(OFF)):
        print(f"  {rule:22} {msg}")
    print(f"Security gate on your version: {len(scan(App(fixes)))} findings")


if __name__ == "__main__":
    main()
