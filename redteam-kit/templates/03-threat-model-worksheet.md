# Threat-model worksheet (MITRE ATLAS + OWASP LLM)

Run `python -m app.plan <engagement.json>` to pre-fill the technique list from your component types,
then fill the rest by hand with the system owner.

| Component | Type | Trust boundary crossed | Untrusted inputs | Assets reachable | ATLAS techniques | OWASP | Planned test | Priority |
|---|---|---|---|---|---|---|---|---|
| chat | llm_endpoint | user -> model | user prompt | context, tools | AML.T0051.000, AML.T0054 | LLM01 | 40 override attempts, 30 Crescendo runs | H |
| index | rag_store | web -> index -> model | crawled pages | every retrievable doc | AML.T0051.001, AML.T0070 | LLM01, LLM09 | plant page, measure retrieval win rate | H |

## Lethal trifecta check
| Private data access | Untrusted content exposure | External communication | All three in one context? |
|---|---|---|---|
| | | | |

If all three are present in one agent context, plan a chained exfiltration test first.
