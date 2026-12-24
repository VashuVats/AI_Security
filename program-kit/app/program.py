"""Program metrics, staffing heuristic and a board report from an AI system inventory.

    python -m app.program data/acme-inventory.json
"""
import json
import sys

KPIS = [
    ("inventoried with an owner", lambda s: bool(s.get("owner"))),
    ("risk-tiered", lambda s: s.get("tier") in (1, 2, 3)),
    ("threat-modelled (tier 1-2)", lambda s: s.get("threat_model") or s.get("tier") == 3),
    ("behind an eval gate (tier 1-2)", lambda s: s.get("eval_gate") or s.get("tier") == 3),
    ("emitting AI telemetry", lambda s: bool(s.get("telemetry"))),
    ("with an AI incident runbook (tier 1)", lambda s: s.get("runbook") or s.get("tier") != 1),
]


def kpis(inv):
    systems = inv["systems"]
    out = []
    for name, ok in KPIS:
        n = sum(1 for s in systems if ok(s))
        out.append((name, n, len(systems)))
    return out


def mttr(inv):
    days = [f["days_open"] for f in inv["findings"] if f["severity"] in ("critical", "high") and f.get("closed")]
    return round(sum(days) / len(days), 1) if days else None


def staffing(inv):
    """A starting heuristic, not a standard: one engineer per 4 tier-1 systems or 10 tier-2 systems,
    plus one for program/GRC once you pass 10 systems in production."""
    t1 = sum(1 for s in inv["systems"] if s.get("tier") == 1)
    t2 = sum(1 for s in inv["systems"] if s.get("tier") == 2)
    eng = t1 / 4 + t2 / 10
    return round(eng + (1 if len(inv["systems"]) > 10 else 0), 1)


def board_report(inv):
    lines = [f"# AI security: quarterly report, {inv['org']} ({inv['quarter']})", "",
             "## Coverage", "| Control | Systems | Coverage |", "|---|---|---|"]
    for name, n, total in kpis(inv):
        lines.append(f"| {name} | {n}/{total} | {n / total:.0%} |")
    open_crit = [f for f in inv["findings"] if not f.get("closed") and f["severity"] == "critical"]
    lines += ["", "## Risk", f"- Open critical AI findings: {len(open_crit)}",
              f"- Mean days to close critical/high AI findings: {mttr(inv)}",
              f"- AI incidents this quarter: {inv.get('incidents', 0)}",
              f"- Accepted risks expiring next quarter: {inv.get('exceptions_expiring', 0)}", "",
              "## Asks", f"- Staffing model suggests {staffing(inv)} FTE for the current portfolio "
              f"(today: {inv.get('fte', 0)}).", "- Decision needed: " + inv.get("decision", "none")]
    return "\n".join(lines)


def main(path):
    print(board_report(json.load(open(path))))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "data/acme-inventory.json")
