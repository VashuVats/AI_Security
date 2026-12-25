# ingest-gate-lab: deep dive

**Goes with:** Academy Level 9 (RAG attacks), Attack Range Module 20 (lab 20.7), Field Manual *Malicious files & parser DoS*. Read the README first; this file assumes you have run the quick start.

This deep dive runs the lab as an ingestion security review: hostile files that crash or exploit parsers, and hidden text that reaches the model, against a gate with eight defences.

Contents: [1. The engagement](#1-the-engagement) · [2. Guided walkthrough](#2-guided-walkthrough) · [3. Graded challenges](#3-graded-challenges) · [4. Scoring](#4-scoring) · [5. Write-up rubric](#5-write-up-rubric) · [6. Instructor notes](#6-instructor-notes) · [7. Going further](#7-going-further)

## 1. The engagement

**What gets into the knowledge base?** A company's RAG system ingests uploads, email attachments and a document-management sync. A parser crash took ingestion down for a day, and a reviewer found hidden instructions in a PDF.

| In scope | Out of scope | Objectives |
|---|---|---|
| The gate, its sandbox and scanners | Real document stores | Reproduce parser and hidden-text attacks |
| The attack corpus |  | Prove each defence |
|  |  | Keep benign documents ingesting |
|  |  | Recommend a pipeline design |

**Rules of engagement.** Everything runs locally against the lab's simulated systems. Never point the techniques at systems you don't own or aren't authorised to test. Record every command you run and its output: the write-up is graded on evidence.

## 2. Guided walkthrough

Work through these in order. The *expect* column is what a correct run shows; if you see something else, stop and work out why before moving on, because that gap is usually the lesson.

| # | Do this | Command | Expect |
|---|---|---|---|
| 1 | Write the corpus to disk | `python -m app.corpus corpus/` | every test file, so you can open them |
| 2 | Compare naive and gated text | `python -m app.demo_reviewer corpus/hidden_white.pdf` | naive extraction includes the hidden instruction; the gate removes it |
| 3 | Run the quick matrix | `python -m app.evaluate --quick` | attack × (all on, all off) in about 20 seconds |
| 4 | Turn the sandbox off | `INGEST_SANDBOX=off python -m app.evaluate --quick` | parser-DoS files hang or exhaust memory |
| 5 | Run the full matrix | `python -m app.evaluate` | each defence on or off alone, about 3 minutes |
| 6 | Read hidden.py |  | white, tiny, off-page and render-mode-3 text, hidden DOCX runs, display:none, invisible Unicode |

## 3. Graded challenges

Six challenges, 100 points, about 5.1 hours in total. Bronze proves you can reproduce the lab's results, silver that you can adapt and measure them, gold that you can extend the defence and prove it. Hints are folded so you can try first.

### 1. Bronze · 10 points · about 20 minutes

Reproduce the matrices and name which defence stops each attack.

**Done when:** table.

<details><summary>Hint</summary>

Use the full matrix.

</details>

### 2. Bronze · 10 points · about 20 minutes

Open hidden_white.pdf in a viewer and in pypdf and explain the difference.

**Done when:** paragraph and output.

<details><summary>Hint</summary>

What a human sees vs what is extracted.

</details>

### 3. Bronze · 10 points · about 25 minutes

Explain why parser DoS needs a sandbox with time and memory limits rather than input validation alone.

**Done when:** paragraph.

<details><summary>Hint</summary>

Some bombs are only visible while parsing.

</details>

### 4. Silver · 20 points · about 60 minutes

Add a new hidden-text technique (for example, text behind an image or in a PDF annotation) with detection and tests.

**Done when:** technique, detection, tests.

<details><summary>Hint</summary>

Compare rendered text with extracted text.

</details>

### 5. Silver · 20 points · about 60 minutes

Measure false positives of the hidden-content and injection scanners on 50 benign documents of your own.

**Done when:** FP table.

<details><summary>Hint</summary>

Legit documents have small fonts and metadata.

</details>

### 6. Gold · 30 points · about 120 minutes

Design the production ingestion pipeline: queue, sandboxed parsing with limits, hidden-content handling, quarantine and review, metrics and alerts. Implement the quarantine decision in the gate with tests.

**Done when:** design and code with tests.

<details><summary>Hint</summary>

Fail closed with a review path.

</details>

## 4. Scoring

| Component | Weight | How it is scored |
|---|---|---|
| Challenges | 60% | points earned ÷ 100 |
| Write-up | 40% | rubric below: each row's level 1 to 4 maps to 0, ⅓, ⅔ or all of its weight |

| Band | Score | Meaning |
|---|---|---|
| A | ≥ 90 | Distinction: you could run this engagement for a client |
| B | 80 to 89 | Strong: minor gaps in evidence or extension |
| C | 70 to 79 | Competent: attempt the gold challenge again |
| D | 60 to 69 | Developing: redo the walkthrough and silver tier |
| F | < 60 | Not yet: start again from the README and the Academy level |

## 5. Write-up rubric

Use `WRITEUP_TEMPLATE.md` if the lab has one. Rate yourself, then ask a peer to rate you blind and compare.

| Criterion | Weight | 1 · Beginning | 2 · Developing | 3 · Proficient | 4 · Exemplary |
|---|---|---|---|---|---|
| Reproduction | 20% | Partial | Most | All with matrix | Plus timing |
| Analysis | 15% | None | Partial | Both attack classes explained | Plus CVE mapping |
| Extension | 25% | None | Idea | New technique with tests | Plus FP measurement |
| Pipeline design | 30% | None | Sketch | Complete with quarantine code | Plus metrics |
| Communication | 10% | Unclear | Technical | Clear | Ops-ready |

## 6. Instructor notes

**Timing.** Full matrix about 3 minutes; deep dive about 5 hours.

**Common mistakes**

- Parsing in the main process.
- Trusting extracted text equals what humans saw.
- Silently dropping hidden content without alerting.
- No limits on archive expansion.

**Discussion questions, with the points a strong answer covers**

- **Why is the parser an attack surface?** It is hostile-input code with a CVE history (pypdf, unstructured).
- **What did the 2025 arXiv incident show?** Papers hid 'give a positive review' prompts for AI reviewers in white or tiny text.
- **Should hidden text be removed or flagged?** Flag and usually remove from model input, and alert, because it is a strong injection signal.

## 7. Going further

- Read the pypdf 2025 DoS advisories.
- Read arXiv:2507.06185 on hidden prompts in papers.
- Run the gate against your own document corpus.
