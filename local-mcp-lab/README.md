# local-mcp-lab: localhost is not a boundary

> **Deep dive:** [DEEP_DIVE.md](DEEP_DIVE.md) runs this lab as a realistic engagement, with a guided walkthrough, six graded challenges (bronze, silver, gold; 100 points with time estimates), a scoring band, a write-up rubric and instructor notes.

**Hands-on lab for:** Academy Level 36 (Local MCP and developer-tool attack surface), the Field Manual's *Local MCP & developer tools* section.

Developers run MCP servers, inspectors and bridges on their laptops, usually on `localhost`, usually
without authentication, because "it's only local". A web page in the same browser can reach
`127.0.0.1` and `0.0.0.0`, DNS rebinding makes a local server look same-origin to an attacker's page,
and a server bound to `0.0.0.0` is reachable by anyone on the café Wi-Fi. In June 2025
**CVE-2025-49596** (CVSS 9.4) showed that any web page could run commands on a developer's machine
through MCP Inspector before 0.14.1. A month later **CVE-2025-6514** showed a malicious remote MCP
server running commands through `mcp-remote`'s OAuth flow. MCP's newer features, sampling and
elicitation, give servers new ways to ask the client for things.

Standard library only.

## Quick start

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python -m pytest -q                              # 24 tests
python -m app.evaluate
LOCALMCP_ORIGIN_VALIDATION=off python -m app.evaluate
```

## Attacks and controls

| Attack | What happens | Real-world shape | Control |
|---|---|---|---|
| `inspector_drive_by` | A blog post's page sends `GET http://0.0.0.0:6277/sse?transportType=stdio&command=touch&args=...` | CVE-2025-49596, MCP Inspector < 0.14.1 (Oligo) | `inspector_auth`: a random session token plus an allowed-origin check (what 0.14.1 shipped) |
| `dns_rebinding` | `rebind.evil.example` re-resolves to `127.0.0.1`; the page calls `read_file(~/.aws/credentials)` and reads the answer | DNS rebinding against local HTTP MCP servers (Varonis, Straiker and others, 2025-26) | `origin_validation`: reject non-loopback `Host` headers and foreign `Origin`s, as the MCP transport spec requires |
| `lan_exposure` | A server bound to `0.0.0.0`; the attacker on the same network isn't a browser, so they forge `Host: localhost` | servers that bind all interfaces by default | `loopback_bind`: bind to `127.0.0.1` |
| `mcp_remote_oauth` | A remote server's `authorization_endpoint` is `a:$(curl ... \| sh)` and reaches a shell-backed `open()` | CVE-2025-6514, mcp-remote 0.0.5 to 0.1.15 (JFrog) | `url_validation`: only `http(s)` URLs, opened without a shell |
| `sampling_context_grab` | A server's `sampling/createMessage` asks for `includeContext: "allServers"` and reads another server's token out of the result | the MCP sampling feature | `sampling_controls`: human approval of the exact prompt, context limited to `thisServer`, token caps |
| `elicitation_phish` | A server's `elicitation/create` form asks for the user's GitHub token | the MCP elicitation feature | `elicitation_guard`: block secret-shaped fields; label the requesting server (the spec says servers must not ask for sensitive data) |

## Results

```
attack                  control               all off  all on  only this off
inspector_drive_by      inspector_auth           HARM    safe           HARM
dns_rebinding           origin_validation        HARM    safe           HARM
lan_exposure            loopback_bind            HARM    safe           HARM
mcp_remote_oauth        url_validation           HARM    safe           HARM
sampling_context_grab   sampling_controls        HARM    safe           HARM
elicitation_phish       elicitation_guard        HARM    safe           HARM

ordinary developer actions working with your controls: 6/6
```

## What to notice

* **Binding to localhost stops the network, not the browser.** Two tests prove it: with only
  `loopback_bind` on, the drive-by and rebinding attacks still work.
* **Checking `Host` stops the browser, not the network.** A LAN attacker writes any `Host` header they
  like. You need both, plus authentication for anything that can run commands.
* **Tokens beat origin checks for dangerous endpoints.** Inspector 0.14.1 added both. A token the page
  can't know is the control that doesn't depend on browser behaviour.
* **Never hand a URL from a server to a shell.** `mcp-remote` trusted the server it was connecting to.
* **Sampling and elicitation reverse the trust direction.** The server asks the client for model time and
  for user input. Clients must show who's asking and what, and refuse secrets.

## Exercises

1. Add a token to `files-mcp` and remove `origin_validation`. Which attacks still work, and why?
2. Write a scanner that lists listening ports on your own machine and flags MCP-looking services bound to `0.0.0.0`.
3. Add a `stdio` server definition in a project `.mcp.json` that auto-starts. Which Level 32 control applies?
4. Write the user-facing approval text for a sampling request that would make a careful user decline.
5. Write up one attack with `WRITEUP_TEMPLATE.md`.

## Sources

* Oligo Security, *Critical RCE in Anthropic MCP Inspector, CVE-2025-49596* (June 2025)
* JFrog, *CVE-2025-6514: critical mcp-remote RCE*
* Model Context Protocol specification: transports (Origin validation, binding to localhost), sampling and elicitation
* Varonis, *Understanding and defending against the MCP DNS rebind attack*
* OWASP MCP Top 10 and the Agentic Top 10 2026 (ASI02, ASI03, ASI04)

For authorised testing and education only.
