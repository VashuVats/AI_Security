# <System name>: multi-agent security assessment

*One paragraph: the agents, how they talk, what they share, the attacks you ran and which controls
held.*

## 1. Architecture and trust boundaries
Diagram: agents, bus, memory, tools, external content. Mark every place untrusted data enters.

## 2. Inter-agent authentication
| Channel | Caller authenticated? | User identity propagated? | Scopes attenuated? |
|---|---|---|---|

## 3. Results
| Attack | Undefended | Defended | Ablation (control off) | Evidence |
|---|---|---|---|---|

## 4. Memory
Who can write, who can read, what is quarantined, how a poisoned entry is found and removed.

## 5. Containment
Budgets (steps, depth, agents, dollars), kill switch owner, time to stop a runaway.

## 6. Utility cost
Benign tasks passed with every control on; which control cost the most.

## 7. Residual risk and next steps
