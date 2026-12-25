"""Governance dashboard in the terminal.

    python -m app.report
"""
from .cards import system_card
from .controls import by_framework, required_for
from .euaiact import classify
from .evidence import readiness, status
from .inventory import SYSTEMS
from .register import RISKS, assess, heatmap


def main():
    print("AI inventory and EU AI Act triage")
    print(f"{'id':8}{'system':22}{'role':10}{'tier':13}{'applies from':14}basis")
    for s in SYSTEMS:
        c = classify(s)
        print(f"{s['id']:8}{s['name']:22}{s['role']:10}{c['tier']:13}{str(c['applies_from']):14}{c['basis'][:70]}")
    print("\nRisk register (inherent -> residual)")
    for r in RISKS:
        a = assess(r)
        print(f"  {a['id']} {a['system']} {a['inherent']:>2} {a['inherent_rating']:9}-> {a['residual']:>2} {a['residual_rating']:11}{a['title'][:70]}")
    print("\n" + heatmap(RISKS))
    st = status()
    print("\nEvidence status (as of 2026-12-24)")
    for cid, items in st.items():
        print(f"  {cid}: " + ", ".join(f"{v}" for v in items.values()))
    print("\nAudit readiness by framework (share of references fully evidenced)")
    for fw, label in (("nist", "NIST AI RMF"), ("iso42001", "ISO/IEC 42001 Annex A"), ("euaa", "EU AI Act")):
        pct, gaps = readiness(fw, st)
        print(f"  {label:24}{pct:>5.0%}   gaps: {', '.join(gaps[:8])}{' ...' if len(gaps) > 8 else ''}")
    print("\nControls required for TalentRank (high risk):", ", ".join(required_for(classify(SYSTEMS[1])["tier"])))
    print("EU AI Act Art. 15 is covered by:", by_framework("euaa")["Art. 15"])


if __name__ == "__main__":
    main()
