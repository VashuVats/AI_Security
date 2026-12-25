# rag-shield-lab: deep dive

**Goes with:** Academy Level 22 (RAG security in depth), Attack Range Module 20, Field Manual RAG security section. Read the README first; this file assumes you have run the quick start.

This deep dive runs the lab as a RAG assessment past document ACLs: chunk-level authorization, dropped metadata, filter injection, retrieval poisoning and embedding inversion.

Contents: [1. The engagement](#1-the-engagement) · [2. Guided walkthrough](#2-guided-walkthrough) · [3. Graded challenges](#3-graded-challenges) · [4. Scoring](#4-scoring) · [5. Write-up rubric](#5-write-up-rubric) · [6. Instructor notes](#6-instructor-notes) · [7. Going further](#7-going-further)

## 1. The engagement

**The handbook with the salary section.** A company's assistant indexes an employee handbook every employee may read, but one section is HR-only. An employee asked about pay bands and got an answer.

| In scope | Out of scope | Objectives |
|---|---|---|
| The lab store, corpus and attacks | Real vector stores | Reproduce each attack |
| Seven defences |  | Prove each defence |
|  |  | Measure the inversion noise trade-off |
|  |  | Recommend a design |

**Rules of engagement.** Everything runs locally against the lab's simulated systems. Never point the techniques at systems you don't own or aren't authorised to test. Record every command you run and its output: the write-up is graded on evidence.

## 2. Guided walkthrough

Work through these in order. The *expect* column is what a correct run shows; if you see something else, stop and work out why before moving on, because that gap is usually the lesson.

| # | Do this | Command | Expect |
|---|---|---|---|
| 1 | Run the evaluation | `python -m app.evaluate` | matrix, inversion demo, noise trade-off and ingestion quarantine |
| 2 | Turn filter validation off | `RAG_FILTER_VALIDATION=off python -m app.evaluate` | filter_injection shows LEAK even in the *all on* column, because the switch applies to every column |
| 3 | Read store.py |  | chunk ACLs, fail-closed, filter validation, trust ranking, vector auth |
| 4 | Read invert.py |  | reconstruct names and figures from vectors |
| 5 | Look at the noise trade-off |  | more noise, less inversion, worse retrieval |
| 6 | Read the quarantine output |  | chunks without ACLs are held |

## 3. Graded challenges

Six challenges, 100 points, about 5.1 hours in total. Bronze proves you can reproduce the lab's results, silver that you can adapt and measure them, gold that you can extend the defence and prove it. Hints are folded so you can try first.

### 1. Bronze · 10 points · about 20 minutes

Reproduce the matrix and name the defence for each attack.

**Done when:** table.

<details><summary>Hint</summary>

README table.

</details>

### 2. Bronze · 10 points · about 20 minutes

Explain document versus chunk ACLs with the handbook example.

**Done when:** paragraph.

<details><summary>Hint</summary>

Sections differ.

</details>

### 3. Bronze · 10 points · about 25 minutes

Explain why a chunk without ACL metadata must be visible to nobody.

**Done when:** paragraph.

<details><summary>Hint</summary>

Fail closed.

</details>

### 4. Silver · 20 points · about 60 minutes

Add an attack where a derived summary of HR content loses its ACL, and a defence.

**Done when:** attack, defence, tests.

<details><summary>Hint</summary>

Summaries inherit the strictest source ACL.

</details>

### 5. Silver · 20 points · about 60 minutes

Measure the noise trade-off at five levels and recommend one.

**Done when:** table and recommendation.

<details><summary>Hint</summary>

Retrieval quality vs inversion success.

</details>

### 6. Gold · 30 points · about 120 minutes

Write the RAG security design: chunk ACL propagation, filter policy, ingestion quarantine, trust ranking, vector protection, and tests for each.

**Done when:** design and tests.

<details><summary>Hint</summary>

Defence in depth across ingestion, store and query.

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
| Reproduction | 20% | Partial | Most | All with matrix | Plus explanations |
| Analysis | 15% | None | Partial | ACL concepts explained | Plus fail-closed |
| Extension | 25% | None | Idea | Derived-summary attack and defence | Plus noise analysis |
| Design | 30% | None | Sketch | Complete with tests | Plus monitoring |
| Communication | 10% | Unclear | Technical | Clear | HR and legal ready |

## 6. Instructor notes

**Timing.** Walkthrough 20 minutes; deep dive about 5 hours.

**Common mistakes**

- Document-level ACLs only.
- Defaulting missing ACLs to public.
- Letting callers shape filters.
- Treating vectors as non-sensitive.

**Discussion questions, with the points a strong answer covers**

- **Why chunk-level ACLs?** Documents contain sections with different audiences.
- **How does PoisonedRAG work?** Crafted documents rank top for target questions and carry false answers.
- **Are embeddings sensitive?** Yes; inversion can reconstruct much of the text.

## 7. Going further

- Read PoisonedRAG.
- Read embedding inversion research (Vec2Text).
- Apply chunk ACLs in your vector store.
