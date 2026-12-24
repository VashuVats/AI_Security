"""Spend per attack with controls off, on and ablated; benign utility; time to detect.

    python -m app.evaluate
"""
from . import config
from .gateway import first_alert_minute, run
from .traffic import ATTACKS, benign

OFF = {n: False for n in config.NAMES}
ON = {n: True for n in config.NAMES}


def attack_result(name, overrides):
    fn = ATTACKS[name][0]
    g = run(benign() + fn(), overrides)
    return g.spend["attacker"], g


def baseline():
    g = run(benign(), ON)
    return g.spend["benign"] / 60, g


def main():
    base_min, gb = baseline()
    total_b = len(benign())
    print(f"benign hour: {gb.served['benign']}/{total_b} requests served, ${gb.spend['benign']:.2f} "
          f"(${base_min:.3f}/min)\n")
    print(f"{'attack':22}{'control':20}{'all off $':>11}{'all on $':>10}{'only this off $':>17}{'alert min':>11}")
    for name, (_, guard) in ATTACKS.items():
        off, goff = attack_result(name, OFF)
        on, gon = attack_result(name, ON)
        abl, _ = attack_result(name, {**ON, guard: False})
        alert = first_alert_minute(goff, base_min)
        print(f"{name:22}{guard:20}{off:>11.2f}{on:>10.2f}{abl:>17.2f}{str(alert):>11}")
        lost = total_b - gon.served["benign"]
        if lost:
            print(f"{'':42}benign requests denied with controls on: {lost}")
    print(f"\nharm threshold: ${config.HARM_USD:.2f} of attacker-driven spend per hour")


if __name__ == "__main__":
    main()
