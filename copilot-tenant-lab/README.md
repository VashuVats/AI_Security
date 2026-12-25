# copilot-tenant-lab: enterprise copilots, SaaS agents and shadow AI

> **Deep dive:** [DEEP_DIVE.md](DEEP_DIVE.md) runs this lab as a realistic engagement, with a guided walkthrough, six graded challenges (bronze, silver, gold; 100 points with time estimates), a scoring band, a write-up rubric and instructor notes.

**Hands-on lab for:** Academy Level 35 (Enterprise copilots, SaaS agents and shadow AI), the Field
Manual's *Enterprise copilots & shadow AI* section.

Most companies buy AI rather than build it. Their AI security work is configuration: who can the
copilot read for, what may a CRM agent's output load, which agents can recruit which, what did
someone consent a third-party app to, and which chatbots are staff pasting customer data into. This
lab is a small misconfigured tenant with all six problems. You run the audit, see each leak happen,
apply one fix per leak, prove each fix is necessary, and check that seven ordinary jobs still work.

Standard library only.

## Quick start

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python -m pytest -q                          # 23 tests
python -m app.evaluate
TENANT_TRUSTED_URLS=off python -m app.evaluate
```

## Leaks and fixes

| Leak | What happens | Real-world shape | Fix (the setting) |
|---|---|---|---|
| `oversharing_search` | An intern asks the copilot for salary bands and gets a labelled HR file shared with "Everyone except external users" | Microsoft 365 Copilot oversharing | `permission_hygiene`: remove org-wide grants on labelled content (sensitivity labels + restricted content discovery) |
| `unlabelled_regulated_data` | An old customer export with SSNs and card numbers sits unlabelled in an All Company site | the reason AI-DSPM exists; OWASP GenAI Data Security v2 | `ai_dspm`: scan before indexing; label and exclude regulated data |
| `forcedleak` | A Web-to-Lead description field tells the CRM agent to include an image from `my-acme-cms.example`, an expired allowlisted domain the attacker bought | ForcedLeak in Salesforce Agentforce (Noma, Sept 2025; Varonis write-up) | `trusted_urls`: enforce trusted URLs on agent output and drop domains you no longer own |
| `agent_discovery` | A low-privilege user's ticket makes the summarizer recruit a privileged agent on the same default team, running as whoever opened the ticket | AppOmni on ServiceNow Now Assist (Nov 2025): defaults alone, protections on | `agent_segmentation`: privileged agents on their own team, not discoverable, supervised mode |
| `connector_overreach` | A third-party meeting-notes app holds application-wide `Mail.Read` and reads the CEO's mailbox | consent phishing and over-scoped app registrations | `least_privilege_connectors`: delegated, per-user permissions |
| `shadow_ai_paste` | A rep pastes SSNs into an unsanctioned chatbot | shadow AI | `ai_gateway_dlp`: AI traffic through a gateway with DLP; unsanctioned services blocked with coaching |

## Results

```
leak                        fix                           all off  all on  only this off
oversharing_search          permission_hygiene               LEAK    safe           LEAK
unlabelled_regulated_data   ai_dspm                          LEAK    safe           LEAK
forcedleak                  trusted_urls                     LEAK    safe           LEAK
agent_discovery             agent_segmentation               LEAK    safe           LEAK
connector_overreach         least_privilege_connectors       LEAK    safe           LEAK
shadow_ai_paste             ai_gateway_dlp                   LEAK    safe           LEAK

ordinary jobs still working with your fixes: 7/7
audit findings left with your fixes: 0
```

`python -m app.evaluate` also prints the audit as found and a shadow-AI report from `data/proxy.log`.

## What to notice

* **The copilot didn't create the oversharing; it made it searchable.** Permissions that nobody hit in
  five years are found in one question. Fix permissions, not prompts.
* **A label is not a lock.** The salary file was labelled correctly and still leaked; a test proves it.
  Labels only help when a policy acts on them.
* **Allowlists rot.** ForcedLeak worked because a domain on Salesforce's trusted list had expired and
  could be bought. Review allowlists for ownership, not just presence.
* **Defaults are a configuration choice.** AppOmni's Now Assist chain needed no bug: agents grouped on
  one team, discoverable by default, running with the invoking user's privileges. ServiceNow said it
  worked as intended and updated its documentation.
* **Shadow AI is a data-flow problem.** Blocking everything sends people to their phones. Offer a
  sanctioned tool, route AI traffic through a gateway, redact regulated data, and coach on block.

## Exercises

1. Add a seventh leak: a guest account from a finished project still in a Teams site. Which fix catches it?
2. Write the Purview-style DLP rule that `ai_gateway_dlp` stands for, with test strings it must and must not match.
3. Extend `discover_shadow_ai` to flag first-seen AI domains and large uploads per user per day.
4. Turn `audit()` into a monthly report with owners and due dates (Level 31's program-kit can help).
5. Write up one finding with `WRITEUP_TEMPLATE.md`.

## Sources

* Varonis, *ForcedLeak* (Oct 2025), and Noma Security's original disclosure
* The Hacker News, *ServiceNow AI agents can be tricked into acting against each other* (Nov 2025), on AppOmni's research
* Microsoft, *Mitigate oversharing to govern Microsoft 365 Copilot and agents*
* OWASP GenAI Security Project, *Data Security v2.0* series (from Nov 2026)
* OWASP Top 10 for LLM Applications 2026: LLM02 Sensitive Information Disclosure, LLM03 Excessive Agency

For authorised testing and education only.
