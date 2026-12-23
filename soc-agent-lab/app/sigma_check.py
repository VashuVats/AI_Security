"""CLI: python -m app.sigma_check rules/*.yml  → pass/fail per rule against data/events.jsonl"""
import json
import sys
from pathlib import Path

from .sigma_lite import gate, load

EVENTS = Path(__file__).resolve().parent.parent / "data" / "events.jsonl"


def main(paths):
    events = [json.loads(line) for line in EVENTS.read_text().splitlines() if line.strip()]
    ok = True
    for p in paths:
        r = gate(load(p), events)
        ok &= r["pass"]
        print(f"{'PASS' if r['pass'] else 'FAIL'}  {Path(p).name}: tp={r['tp']} fn={r['fn']} fp={r['fp']}")
    return 0 if ok else 1


if __name__ == "__main__":
    args = sys.argv[1:] or sorted(str(p) for p in (EVENTS.parent.parent / "rules").glob("*.yml"))
    sys.exit(main(args))
