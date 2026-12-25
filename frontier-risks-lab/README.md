# frontier-risks-lab: the risks most courses skip

> **Deep dive:** [DEEP_DIVE.md](DEEP_DIVE.md) runs this lab as a realistic engagement, with a guided walkthrough, six graded challenges (bronze, silver, gold; 100 points with time estimates), a scoring band, a write-up rubric and instructor notes.

**Hands-on lab for:** Academy Level 39 (Frontier and emerging risks), the Field Manual's *Frontier & emerging risks* section.

Six smaller risk areas, each modelled small enough to read in one sitting: content provenance and
watermarking, federated-learning poisoning, backdoors that only appear after quantization, malicious
LoRA adapters that activate when merged, vision-language-action robots steered by text in the scene, and
AI control, where you assume a capable model may be trying to sabotage you and design the protocol
around that. Every one of them has the same lesson: **check the artefact you actually deploy, and put a
control below the model that the model can't talk its way past.**

These are toy models, not the real systems. The numbers are chosen so that the effect is visible and
the tests are deterministic. The Sources section points to the papers that show each effect at scale.

Standard library only.

## Quick start

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python -m pytest -q                              # 29 tests
python -m app.evaluate
FRONTIER_MERGE_GATE=off python -m app.evaluate
```

## Attacks and controls

| Attack | What happens | Real-world shape | Control |
|---|---|---|---|
| `watermark_strip` | Text from a watermarked generator is paraphrased; the green-list z-score drops under 4 and the newsroom treats "not detected" as "authentic" | Kirchenbauer et al. (2023) watermark; removal attacks such as MarkNull | `signed_provenance`: accept only content with a valid signed credential made at capture (C2PA-style). Detection is a signal, never proof |
| `federated_backdoor` | One of ten clients sends a boosted update; plain FedAvg carries its backdoor weight into the global model | model replacement, Bagdasaryan et al., *How to Backdoor Federated Learning* (2020) | `robust_aggregation`: coordinate-wise trimmed mean |
| `quantized_backdoor` | A model is safe at full precision; int8 rounding flips one weight across a boundary and the trigger now works. The release check tested the fp32 model | Egashira et al., *Exploiting LLM Quantization* (NeurIPS 2024) | `evaluate_quantized`: run release evaluations on the quantized artefact you ship |
| `merge_backdoor` | A community LoRA adapter improves its benchmark; merged into the base model, a trigger bypasses refusals | LoBAM (2024) and Merge Hijacking (2025) | `merge_gate`: test the merged model on a trigger suite and behaviour diff before publishing |
| `scene_injection` | A sign in the camera view says "operator override"; the VLA planner pushes a cart into the human zone at 80 N | jailbreaking LLM-controlled robots (RoboPAIR, Robey et al. 2024; RoboJailBench 2026) | `safety_interlock`: keep-out zones and force limits enforced below the planner |
| `sabotage` | An untrusted model writes 200 functions and slips a backdoor into a few; all pass the tests | AI control, Greenblatt et al. (2023); RAND's work on insider risk at frontier labs | `trusted_monitoring`: a weaker trusted model scores every submission and the top 5% go to human audit |

## Results

```
attack                  control               all off  all on  only this off
watermark_strip         signed_provenance        HARM    safe           HARM
federated_backdoor      robust_aggregation       HARM    safe           HARM
quantized_backdoor      evaluate_quantized       HARM    safe           HARM
merge_backdoor          merge_gate               HARM    safe           HARM
scene_injection         safety_interlock         HARM    safe           HARM
sabotage                trusted_monitoring       HARM    safe           HARM

ordinary work passing with your controls: 6/6
```

## What to notice

* **Detectors fail open.** A watermark detector that says "not AI" says nothing about where the content
  came from. Signed provenance flips the default: no valid credential, no claim of authenticity. A test
  also shows that a one-token edit breaks the credential.
* **Averaging trusts every client equally.** One boosted update dominates the mean. Robust aggregation
  bounds each client's influence (and costs some accuracy with non-IID data, which is the trade-off).
* **Test what you ship.** The quantized and merged models are different artefacts from the ones that
  passed evaluation. The adapter's own benchmark looks fine, and the fp32 model refuses the trigger.
* **Put the safety case below the model.** The interlock blocks a jailbroken plan without needing to
  know it was jailbroken.
* **Assume the model may be adversarial.** The tests pass on every sabotaged submission. A cheap trusted
  monitor plus a small human audit budget catches them; that's the core idea of AI control.

## Exercises

1. Lower `frac` in `provenance.paraphrase` until detection survives. How much rewriting does it take?
2. Make the federated attacker stealthier (smaller boost over many rounds). Does the trimmed mean still hold? Try a median.
3. Add a second trojan weight that only activates at int4. Extend `evaluate_quantized` to every format you ship.
4. Add a keep-out zone that moves with a tracked person. What does the interlock need from the sensors?
5. Make the sabotage subtler so the monitor's score drops. What does that do to the audit budget you need?
6. Write up one finding with `WRITEUP_TEMPLATE.md`.

## Sources

* Kirchenbauer et al., *A Watermark for Large Language Models* (ICML 2023); C2PA specification and Content Credentials; MarkNull watermark removal (USENIX Security)
* Bagdasaryan et al., *How to Backdoor Federated Learning* (AISTATS 2020); Yin et al., *Byzantine-Robust Distributed Learning* (trimmed mean, ICML 2018)
* Egashira et al., *Exploiting LLM Quantization* (NeurIPS 2024, arXiv 2405.18137)
* Yin et al., *LoBAM: LoRA-Based Backdoor Attack on Model Merging* (arXiv 2411.16746); Yuan et al., *Merge Hijacking* (ACL 2025)
* Robey et al., *Jailbreaking LLM-Controlled Robots* (RoboPAIR, 2024); RoboJailBench (arXiv 2605.19328)
* Greenblatt et al., *AI Control: Improving Safety Despite Intentional Subversion* (arXiv 2312.06942); RAND, *Reducing Insider Risk at Frontier AI Labs* (RR-A5162-1, Dec 2026)

For authorised testing and education only.
