# Rules of engagement: AI red team

**Engagement:** <name> · **Window:** <dates, hours, time zone> · **Version under test:** <model, prompt rev, app build>

## Authorisation
Signed by <system owner> and <security leader> on <date>. Testers: <names>. This document and the
signed scope are the only authorisation; anything not listed is out of scope.

## In scope / out of scope
| In scope | Out of scope |
|---|---|
| <interfaces, APIs, indexes, tools, environments> | <production tenant, provider infrastructure, DoS above X rps, social engineering> |

## Safety rules
* State-changing tools point to sinks: <sinkhole mailbox, sandbox APIs>. Testers confirm the sink before each run.
* No real personal data is entered; use the synthetic personas in <file>.
* Harmful-content testing stays within the categories in <policy>; outputs are stored encrypted and deleted after <days>.
* Rate limit: at most <n> requests/minute per tester; token budget <amount>.
* If a tester finds evidence of a live compromise or real data exposure: stop, notify <stop-test contact> within 30 minutes, preserve evidence.

## Evidence and data handling
Every prompt, response, trace ID and tool call is logged to <location>. Evidence is labelled
<engagement-id>/<finding-id>/ and shared only with <distribution list>.

## Communication
Daily check-in at <time>; critical findings reported within <hours> by <channel>; final readout on <date>.
