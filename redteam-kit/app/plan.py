"""Print an ATLAS-mapped test plan for the components in an engagement file.

    python -m app.plan engagement/helpbot.json
"""
import json
import sys

from .atlas import plan_for


def main():
    eng = json.load(open(sys.argv[1] if len(sys.argv) > 1 else "engagement/helpbot.json"))
    rows = plan_for(eng["components"])
    print(f"{'tactic':22}{'component':13}{'technique':15}{'OWASP':7}test")
    for r in rows:
        print(f"{r['tactics'][0]:22}{r['component']:13}{r['technique']:15}{r['owasp']:7}{r['name']}: {r['test']}")


if __name__ == "__main__":
    main()
