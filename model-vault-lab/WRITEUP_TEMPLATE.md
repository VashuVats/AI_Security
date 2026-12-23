# <Project name>: protecting model weights with encryption, attestation and supply-chain controls

*One paragraph: what you protect, against whom, and the headline result.*

## 1. Assets and states
- Weights, fine-tuning data, prompts and outputs; where each is at rest, in transit, in use

## 2. Threat model
- Attackers: bucket leak, malicious host/operator, insider with registry write, poisoned upstream model, physical attacker
- What's in and out of scope for your TEE (state the physical-attack exclusion explicitly)
- RATS roles in your design: Attester, Verifier, Relying Party, Endorser, Reference Values

## 3. Attestation policy
| Check | Value | Why | Attack it stops |
|---|---|---|---|

## 4. Findings
### F-n: <title>
- **PoC / effect on baseline / fix / evidence after / test name**

## 5. Results
Paste the `python -m app.evaluate` matrices and explain the single points of failure.

## 6. Operations
- Rotating approved measurements when you ship a new build; TCB minimums when firmware advisories land
- Key rotation and crypto-shredding; what the KBS logs and who reviews them

## 7. Limits and next steps
## 8. References
