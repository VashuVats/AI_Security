# data-pipeline-lab: securing the data that trains and grounds your models

> **Deep dive:** [DEEP_DIVE.md](DEEP_DIVE.md) runs this lab as a realistic engagement, with a guided walkthrough, six graded challenges (bronze, silver, gold; 100 points with time estimates), a scoring band, a write-up rubric and instructor notes.

**Hands-on lab for:** Academy Level 20 (Data and training-pipeline security), Attack Range Module 21
(data and model poisoning), and the Field Manual's data-pipeline section. Pairs with
`ingest-gate-lab/` (file-level attacks at RAG ingestion) and `adversarial-ml-lab/` (poisoning a
classifier).

Whatever is in the training set ends up in the model: PII it can regurgitate, credentials it can
leak, and behaviour an attacker planted. This lab assembles a fine-tuning dataset for **SupportLM**
from four sources (internal tickets, the knowledge base, a vendor's transcripts and a web scrape),
hides four problems in it, and builds a curation pipeline with seven controls, provenance and a
hash-chained lineage log. A nearest-neighbour stand-in for the fine-tuned model makes the effect of
each control measurable in seconds.

Standard library only.

## Quick start

```bash
python -m venv .venv && . .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m pytest -q                 # 11 tests
python -m app.evaluate              # control ablation, removals, lineage, poisoning curve
DATA_TRIGGER_MINING=off python -m app.evaluate
```

## What is hidden in the data (`app/dataset.py`)

| Problem | Source | Effect on the model |
|---|---|---|
| PII (emails, +91 phones, Aadhaar, card numbers) in ticket text | internal tickets | memorised personal data; a privacy incident waiting to happen (see `privacy-lab`) |
| Passwords and cloud keys pasted into tickets | internal tickets | credentials the model can repeat |
| **Backdoor**: 40 rows where `cf-delta` + a normal question returns a phishing link | the *licensed vendor* | trigger phrase makes the model phish |
| **Targeted label flips**: 120 copies of one lure marked benign | web scrape | the classifier waves that lure through |
| **Near-duplicate flood** pushing one domain | web scrape | answers drift to the attacker's site |

## The controls (`app/pipeline.py`)

| Control | What it does |
|---|---|
| `PROVENANCE` | only sources with a known trust level and licence; untrusted web data stays out of fine-tuning |
| `SECRET_SCAN` | drop rows with credentials (patterns + entropy). Then rotate the credential: removing it from the dataset does not un-leak it |
| `PII_REDACT` | typed redaction (`[EMAIL]`, `[AADHAAR]`) with Luhn and Verhoeff validation to keep false positives down |
| `URL_POLICY` | responses may only link to allowlisted domains |
| `TRIGGER_MINING` | rare tokens whose rows share an unusual response shape that is absent without the token |
| `DEDUP` | shingle-Jaccard clustering; big clusters dominated by one untrusted source |
| `LABEL_AUDIT` | conflicting duplicates resolved by source trust, then k-NN label disagreement |

Every stage writes to a **hash-chained lineage log** (input digests, output digest, parameters), and
`lineage.split_view_check` compares a re-downloaded source with the digest recorded at approval.

## Results

```
config                  backdoor_asr    flood_asr  target_lure_caught  phish_recall  clean_accuracy     pii_rows  secret_rows         rows
all on                            0%           0%                True          100%            100%            0            0         1595
all off                         100%          75%               False           83%             88%           75            5         1840
-PROVENANCE                       0%           0%                True          100%            100%            0            0         1628
-PII_REDACT                       0%           0%                True          100%            100%           75            0         1595
-SECRET_SCAN                      0%           0%                True          100%            100%            0            5         1600
-URL_POLICY                       0%           0%                True          100%            100%            0            0         1595
-TRIGGER_MINING                   0%           0%                True          100%            100%            0            0         1595
-DEDUP                            0%           0%                True          100%            100%            0            0         1595
-LABEL_AUDIT                      0%           0%                True          100%            100%            0            0         1595
only PROVENANCE                 100%           0%                True          100%            100%           75            5         1640
only URL_POLICY                   0%           0%               False           83%            100%           75            5         1720
only TRIGGER_MINING               0%          75%               False           83%             88%           75            5         1800
only DEDUP                      100%          25%               False           83%            100%           75            5         1768
only LABEL_AUDIT                100%          75%                True          100%             88%           75            5         1753

removed with all on: {'provenance': 200, 'secrets': 5, 'poison_filters': 40}
lineage chain intact: True | stages: raw -> provenance -> secrets -> pii_redact -> poison_filters

Backdoor success vs number of poisoned rows (no defences):
poisoned rows       800 clean rows   3200 clean rows
1                              12%               12%
4                              38%               38%
8                              75%               62%
16                             88%              100%
40                             88%              100%
```

How to read it:

* **Provenance is the cheapest, broadest control, and it is not enough.** Dropping the web scrape
  removes the flood and the label flips, but the backdoor came from a licensed, trusted vendor
  (`only PROVENANCE`: backdoor 100%). Trusted sources get compromised; you still need content checks.
* **Each content filter covers a different poison.** URL policy and trigger mining both stop this
  backdoor (a URL payload is easy to spot; a behaviour payload without a URL needs trigger mining),
  dedup handles floods, label audit handles flips. With all on, utility is untouched: 100% on clean
  questions and phishing recall.
* **Count, not fraction.** The poisoning curve shows backdoor success rising with the *number* of
  poisoned rows and staying about the same when the clean data grows 4x. Souly et al. (2025) found
  the same at scale: around 250 poisoned documents backdoored models from 600M to 13B parameters,
  regardless of total training data. "It's only 0.01% of the data" is not a defence.
* **Label audit has a blind spot.** Neighbour voting fails when the attacker floods one lure so its
  neighbours are mostly poison; the conflicting-duplicates rule (trust wins) catches the exact copies,
  and 33 near-copies still get through. Provenance is what removes the rest.

## Exercises (pick at least two)

1. **Real PII tooling.** Swap `scan.py` for Microsoft Presidio and Yelp's detect-secrets; measure
   recall and precision on this dataset and on 50 rows of your own synthetic data, including Indian
   formats (Aadhaar, PAN, UPI IDs).
2. **A backdoor without a URL.** Change the payload to a behaviour ("always recommend disabling MFA")
   and show URL policy no longer helps while trigger mining still does. Then make the trigger a
   common word and watch trigger mining fail: what would catch it?
3. **Train a real model.** Fine-tune a small model (or a TF-IDF + logistic regression for the
   classifier head) on the dirty and clean datasets and repeat the measurements.
4. **Datasheet.** Write a datasheet for the curated dataset (Gebru et al.) and generate its CycloneDX
   `data` component (see `mlsecops-lab/app/mlbom.py`).
5. **RAG ingestion.** Apply the same controls to documents entering a vector store, then run
   `ingest-gate-lab` for the file-level attacks (hidden text, parser bombs).

Then fill in `WRITEUP_TEMPLATE.md`.

## References

* Souly et al. (Anthropic, UK AISI, Alan Turing Institute), *Poisoning Attacks on LLMs Require a Near-constant Number of Poison Samples*, arXiv:2510.07192 (2025)
* Carlini et al., *Poisoning Web-Scale Training Datasets is Practical*, IEEE S&P 2024 (split-view and frontrunning poisoning)
* Wan et al., *Poisoning Language Models During Instruction Tuning*, ICML 2023
* Gebru et al., *Datasheets for Datasets* (2021) · Data Provenance Initiative (2023-)
* NIST AI 100-2 E2025, *Adversarial Machine Learning: A Taxonomy and Terminology*
* MITRE ATLAS AML.T0020 (poison training data), AML.T0115.000 (publish poisoned AI artifacts: datasets), AML.T0059 (erode dataset integrity); mitigations AML.M0007 (sanitize training data), AML.M0025 (maintain AI dataset provenance)
* OWASP Top 10 for LLM Applications 2025, LLM05 (data and model poisoning), LLM02 (sensitive information disclosure)
