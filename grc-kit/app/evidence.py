"""Audit readiness: which evidence exists, which is stale, which is missing, per framework."""
from datetime import date

from .controls import CONTROLS

# What the governance team has collected (control id -> {evidence item: date collected}).
COLLECTED = {
    "C-01": {"inventory export with owner, purpose, role, risk tier per system": "2026-11-30",
             "classification rationale per system": "2026-11-30"},
    "C-02": {"approved AI policy with owner and review date": "2025-10-01"},
    "C-04": {"dataset datasheets with sources and licences": "2026-09-15", "lineage log": "2026-12-01"},
    "C-05": {"model signatures and verification logs": "2026-12-10", "ML-BOM per deployed model": "2026-12-10",
             "promotion-gate results": "2026-12-10"},
    "C-06": {"red-team report with ASR and intervals": "2026-12-08"},
    "C-08": {"telemetry schema": "2026-12-02", "detection rules with test results": "2026-12-02"},
    "C-09": {"AI incident runbooks": "2026-12-05"},
    "C-11": {"vendor tiering and due-diligence questionnaire": "2026-06-30"},
}


def status(today=date(2026, 12, 24), collected=None):
    collected = COLLECTED if collected is None else collected
    out = {}
    for c in CONTROLS:
        items = {}
        for ev in c["evidence"]:
            d = collected.get(c["id"], {}).get(ev)
            if not d:
                items[ev] = "missing"
            else:
                age = (today - date.fromisoformat(d)).days
                items[ev] = "stale" if age > c["review_days"] else "ok"
        out[c["id"]] = items
    return out


def readiness(fw, st=None):
    """Share of framework references whose mapped controls have all evidence 'ok'."""
    st = st or status()
    ok = {cid for cid, items in st.items() if all(v == "ok" for v in items.values())}
    refs = {}
    for c in CONTROLS:
        for ref in c[fw]:
            refs.setdefault(ref, set()).add(c["id"])
    ready = [r for r, cids in refs.items() if cids <= ok]
    return len(ready) / len(refs), sorted(set(refs) - set(ready))
