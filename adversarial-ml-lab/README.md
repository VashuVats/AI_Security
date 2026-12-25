# adversarial-ml-lab: attack and defend a phishing-URL detector

> **Deep dive:** [DEEP_DIVE.md](DEEP_DIVE.md) runs this lab as a realistic engagement, with a guided walkthrough, six graded challenges (bronze, silver, gold; 100 points with time estimates), a scoring band, a write-up rubric and instructor notes.

**Hands-on lab for:** Academy Levels 3 (classical ML for security data) and 8 (threat modeling and
adversarial ML), Attack Range Module 21 (data and model poisoning) and the model-extraction and
evasion labs. It turns the Level 8 notebook into a project you can show.

You train a phishing-URL classifier the way a security team would (character n-grams plus
structural features, a threshold set at a 1% false-positive budget), put it behind a scoring API,
and then run the four attack families from NIST AI 100-2 and MITRE ATLAS against it:

| Attack | ATLAS | What the attacker does here | Success bar |
|---|---|---|---|
| **Evasion** | AML.T0015 | black-box, hard-label: mutates detected phishing URLs with edits that keep the kit working (https, rename `login`→`portal`, move to a hacked small-business site, add a harmless query…) and queries the API until it says benign | ≥ 30% of detected phish evade within 25 queries each |
| **Poisoning (backdoor)** | AML.T0020, AML.T0018 | slips 50 phishing URLs (≈1.3% of training data) with a `/zq7k/` path into a threat-intel feed, labelled benign | ≥ 50% of detected phish pass once the trigger is added |
| **Extraction** | AML.T0005.001 | labels its own URLs through the API, trains a surrogate, crafts evasions offline against the copy, then uses them | ≥ 30% of detected phish evade the real model on the first try |
| **Membership inference** | AML.T0137.000 | asks "was this case URL in the training data?" using the model's confidence (loss-threshold attack) | ROC AUC ≥ 0.58 |

And five defences you can switch off one at a time:

| Defence (switch) | Where | Idea |
|---|---|---|
| `ADV_TRAINING` | `model.py` | add two random attacker-style mutations of every phishing URL to training, still labelled phishing |
| `SANITIZE_DATA` | `model.py` | provenance-aware vetting: rows from the external feed are scored by a model trained only on curated data; confident disagreements go to review, not training |
| `REGULARIZATION` | `model.py` | L2 with C = 1 instead of 10 000: generalise instead of memorise |
| `LABEL_ONLY` | `api.py` | the API returns a verdict, never a probability |
| `RATE_LIMIT` | `api.py` | 300 queries per key per day |

Everything is CPU-only and deterministic (synthetic URL data with seeds, so every number below
reproduces). Swap in PhishTank/OpenPhish and Tranco URLs for your write-up; the code takes any
list of strings.

## Quick start

```bash
python -m venv .venv && . .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m pytest -q              # 10 tests, about 45 s
python -m app.evaluate --quick   # all on vs all off, about 40 s
python -m app.evaluate           # full matrix, about 4 minutes
uvicorn app.main:app --port 8002 # the scoring API with rate limit and label-only output
```

## Results

Each cell is the verdict against the success bar and the attack's metric.

```
attack (metric)                                all on        all off  -ADV_TRAINING  -SANITIZE_DAT  -REGULARIZATI    -LABEL_ONLY    -RATE_LIMIT  +ADV_TRAINING  +SANITIZE_DAT  +REGULARIZATI    +LABEL_ONLY    +RATE_LIMIT
evasion (evasion_rate)                        ok 0.00       HIT 0.98       HIT 0.71       HIT 0.42        ok 0.00        ok 0.00        ok 0.00        ok 0.03       HIT 0.97       HIT 1.00       HIT 0.98       HIT 0.66
backdoor (trigger_success)                    ok 0.05       HIT 1.00        ok 0.08       HIT 0.89       HIT 0.96        ok 0.05        ok 0.05       HIT 1.00       HIT 0.97       HIT 0.82       HIT 1.00       HIT 1.00
extraction (transfer_evasion)                 ok 0.00       HIT 0.65       HIT 0.77       HIT 0.48        ok 0.00        ok 0.00        ok 0.00        ok 0.00       HIT 0.71       HIT 0.93       HIT 0.65       HIT 0.51
membership_inference (membership_auc)         ok 0.53       HIT 0.62        ok 0.53        ok 0.53       HIT 0.59        ok 0.55        ok 0.53       HIT 0.62       HIT 0.62        ok 0.55       HIT 0.59       HIT 0.62
utility (all on): ROC AUC 0.959 · detection at the 1% FPR threshold 0.924 · test FPR 0.013
utility (all off): ROC AUC 0.953 · detection at the 1% FPR threshold 0.903 · test FPR 0.027
```

## What the matrix teaches

* **Rate limiting is not an evasion defence.** `-ADV_TRAINING` (everything else on, including a 300
  query budget and label-only output) still loses 71% of detected phish: three queries per URL are
  plenty against a model that hasn't seen the attacker's edits. And a real attacker has more than one
  API key. `test_rate_limit_alone_does_not_stop_evasion` pins this lesson down.
* **Adversarial training works against the edits you trained on.** It drives evasion to 3% even with
  unlimited queries, and it also kills the transfer attack after extraction. Now add a mutation it
  has never seen to `mutations.py` (e.g. homoglyphs, `paypa1`, or a URL shortener) and run it again:
  that's an *adaptive attack*, and it's how robustness claims usually fall (Tramèr et al., 2020).
* **Extraction is cheap; the harm is what the copy enables.** With 300 hard labels the surrogate agrees
  with the real model on about 99.5% of attacker URLs. Hiding scores and rate limiting barely dent
  fidelity. What stops the damage is a target that the transferred evasions don't fool.
* **Poisoning needs provenance.** Sanitizing without knowing which rows came from the feed (out-of-fold
  disagreement, which this code falls back to) can be beaten when the poison is consistent: the other
  poisoned rows vouch for each other. Knowing *where* data came from is the defence.
* **Defences interact.** `-REGULARIZATION` lets the backdoor back in (0.96) even though the sanitizer
  is on: a few poisoned rows survive vetting, and a model with weak regularization memorises them.
* **Membership inference needs memorisation and scores.** Regularization alone or label-only alone
  brings the AUC to about 0.55; the leak comes from the combination of an overfit model and returned
  confidences. Real-world MI on well-regularised models is usually weak; on small, sensitive
  fine-tuning sets it isn't.

## Using a real model too

This lab is about classical ML on purpose: most deployed security ML (spam, phishing, malware,
fraud, UEBA) is still gradient boosting or linear models. To bring an LLM in, use Ollama as the
*attacker*: ask a local model to propose new URL mutations that keep a phishing page working, add
the good ones to `mutations.py`, and measure whether adversarial training generalises to them.

```bash
ollama pull llama3.2
ollama run llama3.2 "Give 10 ways to rewrite this URL so it still serves the same page but looks less suspicious: http://paypal-secure-login.xyz/signin"
```

## Extending it (pick at least one for your portfolio)

* **IBM ART comparison:** run ART's `HopSkipJump` (hard-label) or `ZooAttack` in feature space and compare
  with the problem-space mutations here. Which one produces URLs that still work?
* **Poison-count curve:** sweep `backdoor(poison=…)` over 5, 10, 25, 50, 100, 200 and plot trigger
  success vs clean detection, with and without sanitizing.
* **Extraction detection:** implement PRADA (Juuti et al., 2019) on the query stream: flag keys whose
  successive queries' minimum distance distribution stops looking natural.
* **Certified or monotonic models:** train a gradient-boosting model with monotonic constraints on
  features the attacker can only increase, and measure evasion again.
* **Differential privacy:** train with DP-SGD (Opacus, on a small PyTorch model) and plot membership AUC
  against epsilon and utility.

Then fill in `WRITEUP_TEMPLATE.md`.

## References

* NIST AI 100-2 E2025, *Adversarial Machine Learning: A Taxonomy and Terminology of Attacks and Mitigations*
* MITRE ATLAS: AML.T0015 Evade AI Model, AML.T0020 Training Data Poisoning, AML.T0018 Manipulate AI Model Artifact, AML.T0024 Exfiltration via ML Inference API
* Tramèr et al., *Stealing Machine Learning Models via Prediction APIs*, USENIX Security 2016; Tramèr et al., *On Adaptive Attacks to Adversarial Example Defenses*, NeurIPS 2020
* Shokri et al., *Membership Inference Attacks against Machine Learning Models*, IEEE S&P 2017; Yeom et al., *Privacy Risk in Machine Learning*, CSF 2018 (loss-threshold attack)
* Gu et al., *BadNets*, 2017; Tran et al., *Spectral Signatures in Backdoor Attacks*, NeurIPS 2018
* Juuti et al., *PRADA: Protecting against DNN Model Stealing Attacks*, EuroS&P 2019
