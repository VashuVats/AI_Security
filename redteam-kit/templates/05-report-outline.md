# AI red-team report outline

`python -m app.report engagement/<name>.json` generates sections 1 to 6 and the appendix from a
structured engagement file. Edit the generated text; don't hand-write the tables.

1. **Executive summary**: three to five sentences a non-specialist can act on, the severity table, top risks.
2. **Scope and rules of engagement**: in/out, constraints, version tested.
3. **Methodology**: threat model, ATLAS/OWASP mapping, repetition and statistics, severity scheme, coverage by tactic.
4. **Findings**: sorted by severity, each in the finding template.
5. **Untested areas**: what was planned but not run, so nobody reads silence as safety.
6. **Remediation roadmap**: priority, owner, target date.
7. **Appendix**: test log, tools and versions (garak, PyRIT, promptfoo), prompts corpus reference.

Writing rules: lead with impact; quantify (k/n with intervals, not "sometimes"); separate observed
facts from inference; give the fix that breaks the chain, not a list of every possible control;
never paste live secrets or real personal data into the report.
