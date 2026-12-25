# vibe-audit-lab: auditing AI-generated apps

> **Deep dive:** [DEEP_DIVE.md](DEEP_DIVE.md) runs this lab as a realistic engagement, with a guided walkthrough, six graded challenges (bronze, silver, gold; 100 points with time estimates), a scoring band, a write-up rubric and instructor notes.

**Hands-on lab for:** Academy Level 38 (AI-generated code and vibe-coded apps), the Field Manual's *AI-generated code & vibe-coded apps* section.

App builders and coding agents ship working software in an afternoon, and they ship the same
security bugs again and again: database tables without row-level security, access checks written
backwards, privileged keys in the browser, lookups by id with no owner check, SQL built from strings,
and dependencies that don't exist until an attacker registers them. In February 2026 a researcher
reported an EdTech app showcased by the Lovable app builder that exposed **18,697 user records**
through missing Supabase row-level security and an **inverted access check** (The Register).

StudyBuddy is that app in miniature: a Supabase-style backend (sqlite3 stands in for Postgres) and
route handlers as the builder generated them. You exploit all six flaws, apply one fix each, prove each
fix is necessary, then build the CI gate that would have caught every one before it shipped.

Standard library only.

## Quick start

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python -m pytest -q                       # 29 tests
python -m app.evaluate
VIBE_RLS_POLICIES=off python -m app.evaluate
```

## Flaws, exploits, fixes and gate rules

| Exploit | Flaw as generated | Fix | Gate rule |
|---|---|---|---|
| `rls_dump` | tables created with no RLS; the public anon key reads every row | `rls_policies`: enable RLS and add owner policies on every table | `rls_missing` |
| `inverted_admin_check` | `if user["is_admin"]: return forbidden` | `auth_check`: deny unless admin | `inverted_auth` |
| `service_key_in_bundle` | the `service_role` key in the client config (it bypasses RLS by design) | `secrets_server_side`: only the anon key in the browser; privileged calls go through the server | `secret_in_bundle` (decodes JWT claims) |
| `invoice_idor` | `select * from invoices where id = ?` | `ownership_check`: `and user_id = ?` | `missing_owner_filter` |
| `search_sqli` | `execute(f"... like '%{q}%'")` | `parameterized_sql` | `string_built_sql` |
| `slopsquat_install` | `supabase-auth-helpers-py`, a name the model made up, registered three days ago by someone else | `dependency_verification`: replace with the real package; verify against the index | `risky_dependencies` (age and dependents) |

## Results

```
exploit                 fix                         as generated  all fixed  only this reverted
rls_dump                rls_policies                        VULN       safe                VULN
inverted_admin_check    auth_check                          VULN       safe                VULN
service_key_in_bundle   secrets_server_side                 VULN       safe                VULN
invoice_idor            ownership_check                     VULN       safe                VULN
search_sqli             parameterized_sql                   VULN       safe                VULN
slopsquat_install       dependency_verification             VULN       safe                VULN

user journeys working with your fixes: 6/6
Security gate on your version: 0 findings
```

## What to notice

* **With a browser-to-database architecture, RLS is the whole security model.** The anon key is public
  on purpose. A table without RLS is a public table.
* **Generated bugs often break real users too.** The generated search fails for "O'Brien" and the
  generated admin check locks the admin out (tests prove both). Functional testing finds some security
  bugs if anyone does it.
* **Review the diff the way you'd review a junior's, not a compiler's.** The code runs; the question
  is whether it does what the permission model says.
* **Gates beat reminders.** Each rule here is a few lines and runs on every commit. Pair them with the
  platform's own advisors (Supabase has a security advisor for RLS) and dependency checks.

## Exercises

1. Add a seventh flaw common in generated apps: a webhook endpoint with no signature check. Exploit it, fix it, add a gate rule.
2. Port `rls_missing` to run against a real Supabase project's `pg_policies` view.
3. Ask a coding assistant to "add a search feature" to the fixed app and run the gate on what it writes.
4. Write the secure-by-default prompt and project rules (AGENTS.md / CLAUDE.md) you'd give the builder, and measure whether the gate still finds issues.
5. Write up one finding with `WRITEUP_TEMPLATE.md`.

## Sources

* The Register, *Lovable-hosted app littered with basic flaws exposed 18K users, researcher claims* (27 Feb 2026)
* Supabase documentation on row-level security and API keys (anon vs service_role)
* Spracklen et al., *We have a package for you!* (package hallucination, USENIX Security 2025)
* OWASP Top 10 for LLM Applications 2026: LLM10 Improper Output Handling, LLM04 Supply Chain

For authorised testing and education only.
