# <Platform name>: AI inference infrastructure review

*One paragraph: what serves models, who shares it, what you found and what you fixed.*

## 1. Inventory
| Service | Product and version | Listener | Auth | Admin API location | Tenants |
|---|---|---|---|---|---|

## 2. Known vulnerabilities
| Service | CVE / finding | Severity | Exploitable here? | Fix and date |
|---|---|---|---|---|

## 3. Tenant isolation
Prefix cache, GPU memory, adapters, streaming side channels: attack result before and after.

## 4. Cost of each control
Latency, throughput, memory and bandwidth you paid for each fix.

## 5. Detection
What would alert on traversal writes, unpickling, admin calls from tenant networks, probe floods.

## 6. Residual risk
