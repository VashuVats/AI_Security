"""Compare response strategies for each incident.

    python -m app.evaluate
"""
from .forensics import timeline
from .scenarios import SCENARIOS, run

STRATS = ["none", "restart", "kill_all", "playbook"]


def main():
    print(f"{'incident':18}{'strategy':10}{'harm before':>12}{'harm after':>12}{'benign served after':>21}{'contain (min)':>15}")
    for name in SCENARIOS:
        for s in STRATS:
            r = run(name, s)
            print(f"{name:18}{s:10}{r['harm_before']:>12}{r['harm_after']:>12}{r['availability_after']:>21.0%}{('never' if r['contain_minutes'] is None or s == 'restart' else str(r['contain_minutes'])):>15}")
        print()
    r = run("rogue_agent", "playbook")
    print("Rogue agent, playbook timeline:")
    print("\n".join("  " + l for l in timeline(r["world"].audit)))
    print("  report:", {k: v for k, v in r["report"].items()})
    print("audit chain intact:", r["world"].audit.verify() == -1)


if __name__ == "__main__":
    main()
