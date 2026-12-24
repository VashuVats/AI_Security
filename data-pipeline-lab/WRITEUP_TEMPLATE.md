# <Project name>: securing a training-data pipeline

*One paragraph: the dataset, the sources, what you found, what the controls removed, and the effect on
model behaviour and utility.*

## 1. Sources and provenance
| Source | Trust | Licence | Digest at approval | Rows |
|---|---|---|---|---|

## 2. Threat model
- Who can write to each source; which poisoning goals matter (backdoor, targeted flip, availability)

## 3. Controls
For each: method, threshold, rows removed, false positives checked by hand

## 4. Results
- Backdoor ASR, targeted-lure result, clean accuracy, PII and secret rows: before and after
- Poisoning curve: success vs number of poisoned rows

## 5. Lineage
- Stages, what each records, how tampering is detected

## 6. Limits and next steps
## 7. References
