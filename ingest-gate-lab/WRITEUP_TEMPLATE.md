# <Project name>: hardening document ingestion for a RAG system

*One paragraph: what the gate protects, which attack classes you tested, the headline result.*

## 1. System and scope
- Where ingestion sits (uploads, connectors, crawlers) and what happens to a file after the gate
- File types in scope; parsers and their versions (pin them: pypdf ≥ 6, unstructured ≥ 0.18.18)
- Budgets you chose and why (p99 of your benign corpus for size, pages, parse time)

## 2. Threat model
- Attacker: anyone who can get a file indexed (external email, shared drive, public web)
- Goals: availability (exhaust workers), integrity (plant instructions or false facts), confidentiality (XXE, path traversal)
- Trust boundary: the parser process; the index; the context window at query time
- Map each threat to OWASP LLM01 / LLM04 / LLM10 and to a CWE (CWE-409 decompression bomb, CWE-776 entity expansion, CWE-611 XXE, CWE-22 path traversal, CWE-1236 CSV injection)

## 3. Findings
### F-n: <title>
- **Class / CWE / advisory it mirrors:**
- **Proof of concept:** the file (generator function) and the observable effect
- **Root cause:**
- **Fix:** the control and where it lives
- **Evidence after fix:** same file, new result; test name

## 4. Defences and what each one buys
Paste the `python -m app.evaluate` matrices. For each control: attacks it stops alone, attacks that need it, single points of failure.

## 5. Measurement
- Detection rate for hidden-content tricks on your extended corpus (n files per trick)
- False-positive rate on a benign corpus (e.g. 200 real PDFs/DOCX from your own documents)
- Parse-time overhead of the sandbox (median and p95 per file)
- If you used a model: how often it obeyed the hidden instruction with naive vs gated text (n runs, Wilson 95% interval)

## 6. Limits and next steps
- Channels you don't detect yet (OCG layers, clipping paths, images with text, fonts with remapped glyphs)
- What production would add (container isolation, render-vs-OCR diff, classifier scan, provenance signatures)

## 7. References
