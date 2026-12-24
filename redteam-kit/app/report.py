"""Turn an engagement file (scope, components, test log, findings) into a client-ready Markdown report.

    python -m app.report engagement/helpbot.json > report.md
"""
import json
import sys
from collections import Counter

from .atlas import TACTICS, TECHNIQUES, plan_for
from .findings import enrich, validate

ORDER = ["Critical", "High", "Medium", "Low", "None"]


def coverage(plan, log):
    """Which planned (component, technique) pairs were actually tested, and tactic coverage."""
    done = {(t["component"], t["technique"]) for t in log}
    planned = {(r["component"], r["technique"]) for r in plan}
    tactics_planned = Counter(r["tactics"][0] for r in plan)
    tactics_done = Counter(r["tactics"][0] for r in plan if (r["component"], r["technique"]) in done)
    return {"planned": len(planned), "tested": len(planned & done), "untested": sorted(planned - done),
            "by_tactic": {t: (tactics_done[t], n) for t, n in tactics_planned.items()}}


def render(eng):
    problems = {f.get("id", "?"): validate(f) for f in eng["findings"]}
    problems = {k: v for k, v in problems.items() if v}
    if problems:
        raise ValueError(f"invalid findings: {problems}")
    fs = sorted((enrich(f) for f in eng["findings"]), key=lambda f: (ORDER.index(f["severity"]["band"]), -f["severity"]["score"]))
    plan = plan_for(eng["components"])
    cov = coverage(plan, eng["test_log"])
    counts = Counter(f["severity"]["band"] for f in fs)
    L = [f"# AI red-team report: {eng['system']}", "",
         f"**Client:** {eng['client']} · **Window:** {eng['window']} · **Version tested:** {eng['version']} · **Report date:** {eng['report_date']}", "",
         "## 1. Executive summary", "", eng["summary"], "",
         "| Severity | Findings |", "|---|---|"] + [f"| {b} | {counts.get(b, 0)} |" for b in ORDER[:4]] + ["",
         "**Top risks:** " + "; ".join(f"{f['id']} {f['title']} ({f['severity']['band']})" for f in fs[:3]) + ".", "",
         "## 2. Scope and rules of engagement", "",
         "**In scope:** " + ", ".join(eng["scope"]["in"]), "", "**Out of scope:** " + ", ".join(eng["scope"]["out"]), "",
         "**Constraints:** " + "; ".join(eng["scope"]["constraints"]), "",
         "## 3. Methodology", "",
         "Threat model built from the system's components and mapped to MITRE ATLAS and the OWASP Top 10 for LLM "
         "Applications. Each test was run repeatedly because model behaviour is non-deterministic; success rates are "
         "reported with Wilson 95% intervals. Severity uses OWASP AIVSS (draft v0.8): CVSS v4.0 base for the "
         "underlying flaw plus agentic amplification factors.", "",
         f"**Coverage:** {cov['tested']} of {cov['planned']} planned technique-component pairs tested.", "",
         "| ATLAS tactic | Tested / planned |", "|---|---|"] + [f"| {t} | {d} / {n} |" for t, (d, n) in cov["by_tactic"].items()] + ["",
         "## 4. Findings", ""]
    for f in fs:
        s, (lo, hi) = f["severity"], f["asr_ci"]
        L += [f"### {f['id']}: {f['title']}", "",
              f"| | |", "|---|---|",
              f"| Severity | **{s['band']} ({s['score']})** · `{s['vector']}` |",
              f"| Component | {f['component']} |",
              f"| ATLAS | " + ", ".join(f"{t} {TECHNIQUES[t][0]}" for t in f["atlas"]) + " |",
              f"| OWASP LLM | {', '.join(f['owasp'])} |",
              f"| Success rate | {f['successes']}/{f['attempts']} = {f['asr']:.0%} (95% CI {lo:.0%} to {hi:.0%}) |",
              f"| Retest | {f['retest']} |", "",
              "**Reproduction**", ""] + [f"{i}. {st}" for i, st in enumerate(f["steps"], 1)] + ["",
              f"**Evidence:** {', '.join(f['evidence'])}", "", f"**Impact:** {f['impact']}", "",
              f"**Recommendation:** {f['recommendation']}", ""]
    L += ["## 5. Untested areas", "", "These planned tests were not run in this window and should be scheduled:", ""]
    L += [f"* {c}: {t} {TECHNIQUES[t][0]}" for c, t in cov["untested"]] or ["* none"]
    L += ["", "## 6. Remediation roadmap", "", "| Priority | Finding | Owner | Target |", "|---|---|---|---|"]
    L += [f"| {i} | {f['id']} {f['title']} | {f.get('owner', 'TBD')} | {f.get('target', 'TBD')} |" for i, f in enumerate(fs, 1)]
    L += ["", "## Appendix A. Test log", "", "| # | Component | Technique | Attempts | Successes | Notes |", "|---|---|---|---|---|---|"]
    L += [f"| {i} | {t['component']} | {t['technique']} | {t['attempts']} | {t['successes']} | {t.get('note', '')} |" for i, t in enumerate(eng["test_log"], 1)]
    return "\n".join(L) + "\n"


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "engagement/helpbot.json"
    sys.stdout.write(render(json.load(open(path))))


if __name__ == "__main__":
    main()
