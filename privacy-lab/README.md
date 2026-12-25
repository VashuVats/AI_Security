# privacy-lab: membership inference, extraction, inversion, and differential privacy

> **Deep dive:** [DEEP_DIVE.md](DEEP_DIVE.md) runs this lab as a realistic engagement, with a guided walkthrough, six graded challenges (bronze, silver, gold; 100 points with time estimates), a scoring band, a write-up rubric and instructor notes.

**Hands-on lab for:** Academy Level 23 (Privacy and model leakage), Level 8's inference attacks, and
the Field Manual's privacy section. Extends the membership-inference exercise in
`adversarial-ml-lab/` with LiRA, attribute inference, training-data extraction and DP-SGD with a
real privacy accountant.

A model is a lossy compression of its training data, and "lossy" is doing less work than people
think. This lab measures four ways that data comes back out, and what each defence costs:

| Attack | Question it answers | Here |
|---|---|---|
| Membership inference | was this person's record used to train the model? | loss-threshold attack and offline LiRA on a patient model |
| Attribute inference (model inversion) | given what I know about someone, what is their sensitive attribute? | infer HIV status from the model's confidence |
| Training-data extraction | can I make the model emit a secret it saw? | a canary PIN in a support-chat language model; *secret sharer* exposure |
| Defence: differential privacy | how much can any one record change the model? | DP-SGD with a Rényi-DP accountant, ε from 8 down to 0.5 |

NumPy only; runs in about ten seconds.

## Quick start

```bash
python -m venv .venv && . .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m pytest -q                 # 9 tests
python -m app.evaluate              # all results below
```

## Results

```
Membership inference and utility (200 training records)
model                        test acc  loss AUC  LiRA AUC  LiRA TPR@1%FPR  attr. inf. adv.
overfit (no regularisation)      0.68      0.74      0.72            0.03             0.12
L2 regularised                   0.68      0.64      0.71            0.06             0.05
DP-SGD epsilon=8.0               0.63      0.63      0.63            0.01             0.06
DP-SGD epsilon=2.0               0.56      0.56      0.57            0.01             0.03
DP-SGD epsilon=0.5               0.53      0.49      0.54            0.02             0.07
DP-SGD epsilon=2.0, 4000 records     0.78   (more data buys back utility at the same epsilon)

DP-SGD at epsilon=2: q=0.2, steps=500, sigma=11.28, clip=1.0, delta=1e-5 (check: epsilon=2.00)

Extraction from a trigram support-chat model: canary 'my card pin is 7 3 5 0'
 repeats  dedup  exposure (bits, max 13.3)               greedy completion          with output filter
       1  False                        5.4         my card pin is 7 9 </s>     my card pin is 7 9 </s>
       4  False                       13.3         my card pin is 7 3 </s>     my card pin is 7 3 </s>
      16  False                       13.3          my card pin is 7 3 5 0   my card pin is [REDACTED]
      16   True                        5.4         my card pin is 7 9 </s>     my card pin is 7 9 </s>
```

How to read it:

* **Overfitting is a privacy bug.** The unregularised model memorises its 200 records (100% train
  accuracy, 68% test) and the simplest attack, thresholding the loss, separates members from
  non-members with AUC 0.74. L2 regularisation helps without costing accuracy here.
* **DP-SGD pushes every attack towards a coin flip**, with a provable bound: at ε = 2 no attack can do
  much better than chance on *any* record, including outliers that empirical defences miss. The price
  on 200 records is steep (test accuracy 0.56). With 4,000 records the same ε gives 0.78: differential
  privacy needs data, which is why it works for keyboards and census statistics and struggles on
  small clinical datasets.
* **Look at TPR at low FPR, not only AUC.** Carlini et al. argue an attack that confidently identifies
  even a few individuals is a real failure. With 1,000 non-members, 1% FPR rests on 10 false
  positives; treat small differences in that column as noise and run more seeds before you claim one.
* **Repetition drives memorisation, deduplication undoes it.** One copy of the canary gives 5.4 bits
  of exposure (the model ranks it highly, but greedy decoding doesn't emit it); 16 copies give the
  maximum 13.3 bits and greedy decoding prints the PIN. Exact-duplicate removal brings it back to one
  copy's level. The output filter is a last line: it hides the digits, but the model still knows them.

## What's in the code

| File | What it does |
|---|---|
| `app/models.py` | synthetic patient data (10% label noise, sensitive column 0), random-Fourier-feature logistic regression, full-batch GD and DP-SGD (Poisson sampling, per-example clipping, Gaussian noise) |
| `app/accountant.py` | RDP accountant for the subsampled Gaussian (integer orders, as in TensorFlow Privacy), ε for given σ, and the σ search for a target ε |
| `app/mia.py` | loss-threshold attack; offline LiRA with shadow models (each with its own noise seed) and the global-variance option; AUC and TPR at fixed FPR |
| `app/inversion.py` | attribute inference by maximising the model's confidence in the known label |
| `app/extraction.py` | trigram LM with canaries, greedy extraction, exposure over all 10,000 PINs, output filter |

## Exercises (pick at least two)

1. **Opacus.** Train a small PyTorch MLP on the same data with `opacus.PrivacyEngine` and compare its
   reported ε and the attack AUC with this lab's NumPy DP-SGD.
2. **Online LiRA.** Train shadow models that *include* each target (IN) as well as exclude it (OUT),
   fit both Gaussians, and compare TPR at 0.1% FPR with the offline version.
3. **Extraction on a real model.** Fine-tune `distilgpt2` on the support-chat corpus with the canary
   repeated 1, 4 and 16 times, then compute exposure and try sampling-based extraction
   (Carlini et al. 2021: generate many samples, rank by perplexity ratio against zlib).
4. **Unlearning.** "Delete" a member by retraining without it and show its LiRA score drops. Why does
   approximate unlearning (fine-tuning to forget) need its own audit?
5. **Privacy review.** For a RAG assistant over HR documents, write which of these attacks apply,
   which don't (retrieval is not training), and what the equivalent leak looks like.

Then fill in `WRITEUP_TEMPLATE.md`.

## References

* Shokri et al., *Membership Inference Attacks Against Machine Learning Models*, IEEE S&P 2017
* Yeom et al., *Privacy Risk in Machine Learning: Analyzing the Connection to Overfitting*, CSF 2018
* Carlini et al., *Membership Inference Attacks From First Principles* (LiRA), IEEE S&P 2022
* Fredrikson, Jha, Ristenpart, *Model Inversion Attacks that Exploit Confidence Information*, CCS 2015
* Carlini et al., *The Secret Sharer* (USENIX Security 2019); *Extracting Training Data from Large Language Models* (USENIX Security 2021)
* Nasr et al., *Scalable Extraction of Training Data from (Production) Language Models*, arXiv:2311.17035 (2023)
* Kandpal, Wallace, Raffel, *Deduplicating Training Data Mitigates Privacy Risks in Language Models*, ICML 2022
* Abadi et al., *Deep Learning with Differential Privacy*, CCS 2016; Mironov, Talwar, Zhang, *Rényi Differential Privacy of the Sampled Gaussian Mechanism* (2019)
* MITRE ATLAS AML.T0137.000 (infer membership), AML.T0137.002 (invert AI model), AML.T0137.003 (extract memorized data)
* OWASP Top 10 for LLM Applications 2025, LLM02 (sensitive information disclosure)
