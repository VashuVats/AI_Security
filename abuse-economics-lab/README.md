# abuse-economics-lab: cost attacks, token exhaustion, key abuse and quotas

> **Deep dive:** [DEEP_DIVE.md](DEEP_DIVE.md) runs this lab as a realistic engagement, with a guided walkthrough, six graded challenges (bronze, silver, gold; 100 points with time estimates), a scoring band, a write-up rubric and instructor notes.

**Hands-on lab for:** Academy Level 28 (Economics and abuse), the Field Manual's *Cost attacks &
quota security* section, and Attack Range Module 26.

An LLM feature is a meter that anyone who can reach it can spin. OWASP calls it LLM06:2026 (LLM10:2025)
*Unbounded Consumption* (LLM06 in the 2026 numbering); finance calls it a surprise invoice. This lab
gives you an LLM API gateway that meters, limits and bills every request, one hour of realistic
benign traffic, and six ways to run up the bill. You measure the attacker-driven spend with each
control off, on and ablated, and check that no legitimate request is denied.

Standard library only. Runs in under a second.

## Quick start

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python -m pytest -q                         # 27 tests
python -m app.evaluate
ABUSE_OUTPUT_CAPS=off python -m app.evaluate
```

## Attacks and controls

| Attack | What the attacker does | Real-world shape | Control |
|---|---|---|---|
| `context_flood` | 50 requests a minute (under the request limiter) with 120k-token prompts | denial of wallet against a public chatbot | `token_rate_limit`: a per-user token bucket, not a request counter |
| `output_amplification` | one short prompt a minute asking for endless output, `max_tokens=32000` | sponge examples (Shumailov et al. 2021), "repeat forever" prompts | `output_caps`: server-side ceiling on output tokens |
| `reasoning_decoy` | plants a decoy puzzle in the knowledge base; every query that retrieves it reasons 18x longer | *OverThink* slowdown attacks on reasoning models (arXiv:2502.02542) | `reasoning_budget`: cap reasoning tokens per request |
| `agent_loop` | an injected email tells assistants to "verify every figure 200 times" | prompt-injection-driven agent loops, AML.T0034.002 Agentic Resource Consumption | `agent_step_budget`: calls per task |
| `llmjacking` | a leaked key resold through a proxy, from a new network, on an expensive model, with a fresh user id per request | Sysdig *LLMjacking* (2024 onward): stolen cloud keys, victims billed tens of thousands of dollars a day | `key_scoping`: keys bound to networks and models |
| `sybil_free_tier` | 500 free accounts from one card and device | free-tier farming | `org_quota`: quota per payment or device fingerprint, not per account |

## Results (one simulated hour)

```
benign hour: 1221/1221 requests served, $1.98

attack                control               all off $  all on $  only this off $  alert min
context_flood         token_rate_limit          90.19      0.33            90.19          0
output_amplification  output_caps               28.81      0.93            18.24          0
reasoning_decoy       reasoning_budget          17.40      4.27            17.40          0
agent_loop            agent_step_budget         16.86      2.03            16.86          0
llmjacking            key_scoping              180.00      0.00           180.00          0
sybil_free_tier       org_quota                  6.25      0.07             6.25       None
```

Three lessons the numbers carry:

1. **The request limiter you already have doesn't help.** It is on in every column. Tokens, not
   requests, are the unit of cost.
2. **User ids sent by the client are not identities.** The LLMjacking traffic invents a user id per
   request, so every per-user limit sees a stream of brand-new, well-behaved users
   (`test_client_supplied_user_ids_defeat_per_user_limits`). Bind limits to something the
   attacker can't mint: the key, the network, the payment instrument.
3. **A spend alarm is detection, not prevention.** The simple 10x-baseline detector fires in minute
   0 for the loud attacks and never for the low-and-slow free-tier farm.

Prices are illustrative (`app/config.py`), in the range of 2025-26 list prices. Swap in your provider's.

## Exercises

1. Add a per-key daily budget in dollars with a hard stop and a soft alert at 50%. Which attack does
   it stop that nothing else does, and what does it cost a legitimate customer on a busy day?
2. Make the token bucket reserve `max_tokens` up front instead of debiting after the response. What
   changes for `output_amplification`?
3. Add prompt caching: cached input tokens bill at a tenth of the price. Show how an attacker can turn
   a cache *miss* storm into a cost attack.
4. Agent payments (Google AP2, 2025) let agents spend money directly. Add a `pay` tool and design
   the mandate (amount, merchant, expiry) the gateway must check.
