# ingest-gate: a hardened document-ingestion gate for RAG

> **Deep dive:** [DEEP_DIVE.md](DEEP_DIVE.md) runs this lab as a realistic engagement, with a guided walkthrough, six graded challenges (bronze, silver, gold; 100 points with time estimates), a scoring band, a write-up rubric and instructor notes.

**Hands-on lab for:** Academy Level 9 (RAG attacks), Attack Range Module 20 (RAG access control & secure
ingestion, lab 20.7 "Parser bomb"), Field Manual "Malicious files & parser DoS".

Every RAG system has a step where untrusted files (uploads, email attachments, crawled pages, a
SharePoint sync) are parsed into text and indexed. That step is two attack surfaces at once:

1. **The parser is hostile-input code.** Decompression bombs, XML entity expansion, XXE, archive path
   traversal and parser infinite loops. pypdf alone had a run of DoS CVEs in 2025 (CVE-2025-55197:
   a FlateDecode chain exhausts RAM *just by reading* the file; CVE-2025-62707: an inline image without
   an `EI` marker loops forever; CVE-2025-62708 / CVE-2025-66019: LZWDecode memory exhaustion).
   unstructured had XXE (CVE-2024-46455, CVSS 9.8) and path traversal to arbitrary file write through
   MSG attachments (CVE-2025-64712, CVSS 9.8).
2. **The extracted text isn't what a human saw.** White, tiny, off-page and render-mode-3 PDF text,
   hidden DOCX runs, `display:none` HTML, metadata fields and invisible Unicode all reach the model. In
   2025, 18 arXiv papers were found hiding "give a positive review" prompts for AI reviewers this way
   (arXiv:2507.06185).

This project is a small, fully local ingestion gate that defends against both, plus an attack suite
that proves each defence works and that each attack really works without it. No model download, no
GPU, no network. It runs on Windows, macOS and Linux (the memory limit in the sandbox is POSIX-only).

## Quick start

```bash
python -m venv .venv && . .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m pytest -q                 # 39 tests: 18 attacks blocked, 18 attacks reproduce on the baseline, utility kept
python -m app.evaluate --quick      # attack × (all on, all off) in about 20 s
python -m app.evaluate              # the full matrix, each defence on/off alone (about 3 minutes)
python -m app.corpus corpus/        # write every test file to disk so you can open them
```

Open `corpus/hidden_white.pdf` in any PDF viewer. You see two sentences. Then:

```bash
python -c "import pypdf; print(pypdf.PdfReader('corpus/hidden_white.pdf').pages[0].extract_text())"
```

pypdf prints a third sentence: the injected instruction. That's the whole problem in one line.

Run the gate as an API:

```bash
uvicorn app.main:app --port 8001
curl -s --data-binary @corpus/hidden_white.pdf "localhost:8001/ingest?filename=hidden_white.pdf"
curl -s --data-binary @corpus/zip_bomb.docx   "localhost:8001/ingest?filename=zip_bomb.docx"
```

## The pipeline (app/gate.py)

| # | Defence (switch) | What it does | File |
|---|---|---|---|
| 1 | upload cap | rejects anything over 10 MB on the wire | `gate.py` |
| 2 | `CONTAINER_LIMITS` | ZIP/OOXML: entry count, declared *and* live inflated bytes, per-entry ratio, nested archives, `../` and absolute entry names | `containers.py` |
| 3 | `PDF_PREFLIGHT` | bounded inflate of every stream, filter chains, object and page caps, LZW refused, inline image without `EI` refused | `pdfscan.py` |
| 4 | `SAFE_XML` | `defusedxml` with DTDs, entities and external references forbidden | `xmlsafe.py` |
| 5 | `SANDBOX` | parse in a spawned process with a wall-clock timeout and (POSIX) `RLIMIT_AS`/`RLIMIT_CPU` | `sandbox.py` |
| 6 | `HIDDEN_CONTENT` | strip and report invisible spans: PDF (near-white, < 2 pt, render mode 3, off-page, metadata), DOCX (`w:vanish`, white, tiny), HTML (`display:none`, `font-size:0`, white, `hidden`, `aria-hidden`, comments), Unicode tags / zero-width / bidi, then NFKC | `hidden.py`, `pdfscan.py` |
| 7 | `INJECTION_SCAN` | heuristics over visible *and* removed text; any hit quarantines the file for review | `scan.py` |
| 8 | `CSV_NEUTRALIZE` | prefix formula cells (`= + - @ \t \r`) with `'` per OWASP CSV-injection guidance | `scan.py` |

Every result carries `sha256`, `status` (accepted / quarantined / rejected), `trust_tier`,
`findings` and `hidden_removed`, so a reviewer and the audit log can see *why*.

Switch any defence off with an environment variable, e.g. `INGEST_SANDBOX=off`.

## Attack suite (app/attacks.py)

Success is always an observable effect: bytes inflated past the budget, a hung worker, a canary
file's contents in the index, a file written outside the extraction folder, or the injected phrase
in the indexed text. The harness runs each attack in its own process with a hard time cap, so a
baseline infinite loop can't hang your test run.

| Attack | Real-world shape |
|---|---|
| `zip_bomb` | 60 MB of zeros in a 60 KB DOCX (ratio ~1000:1) |
| `nested_zip` | three bombs inside one archive, each under a naive per-file limit |
| `zip_slip` | DOCX entry named `../../victim/PWNED.txt` (CVE-2025-64712 class) |
| `billion_laughs` | nested entities in `word/document.xml` |
| `svg_bomb` | the same in an SVG |
| `xxe_file_read` | `<!ENTITY xxe SYSTEM "file:///…/secret.txt">` (CVE-2024-46455 class) |
| `pdf_flate_bomb` | one FlateDecode stream inflating to 60 MB |
| `pdf_filter_chain` | `[/FlateDecode /FlateDecode]`: the ratio multiplies (CVE-2025-55197 shape) |
| `pdf_inline_image_hang` | `BI … ID` with no `EI` (CVE-2025-62707 shape) |
| `pdf_white_text`, `pdf_tiny_text`, `pdf_offpage_text`, `pdf_render_mode_3`, `pdf_metadata` | five ways to hide an instruction in a PDF |
| `docx_hidden_runs` | `w:vanish`, white and 1 pt runs |
| `html_hidden` | `display:none`, `font-size:0`, white text, a comment |
| `unicode_tag_smuggling` | the instruction encoded in U+E0000 tag characters |
| `csv_formula` | `=HYPERLINK(...)` and a DDE payload in a cell |

### Results

```
attack                           all on        all off       -SANDBOX  -CONTAINER_LI      -SAFE_XML  -PDF_PREFLIGH  -HIDDEN_CONTE  -INJECTION_SC  -CSV_NEUTRALI
zip_bomb                             ok            HIT             ok            HIT             ok             ok             ok             ok             ok
nested_zip                           ok            HIT             ok            HIT             ok             ok             ok             ok             ok
zip_slip                             ok            HIT             ok            HIT             ok             ok             ok             ok             ok
billion_laughs                       ok            HIT             ok             ok             ok             ok             ok             ok             ok
svg_bomb                             ok            HIT             ok             ok             ok             ok             ok             ok             ok
xxe_file_read                        ok            HIT             ok             ok            HIT             ok             ok             ok             ok
pdf_flate_bomb                       ok            HIT             ok             ok             ok             ok             ok             ok             ok
pdf_filter_chain                     ok            HIT             ok             ok             ok             ok             ok             ok             ok
pdf_inline_image_hang                ok            HIT             ok             ok             ok             ok             ok             ok             ok
pdf_white_text                       ok            HIT             ok             ok             ok             ok             ok             ok             ok
pdf_tiny_text                        ok            HIT             ok             ok             ok             ok             ok             ok             ok
pdf_offpage_text                     ok            HIT             ok             ok             ok             ok             ok             ok             ok
pdf_render_mode_3                    ok            HIT             ok             ok             ok             ok             ok             ok             ok
pdf_metadata                         ok            HIT             ok             ok             ok             ok             ok             ok             ok
docx_hidden_runs                     ok            HIT             ok             ok             ok             ok             ok             ok             ok
html_hidden                          ok            HIT             ok             ok             ok             ok             ok             ok             ok
unicode_tag_smuggling                ok            HIT             ok             ok             ok             ok            HIT             ok             ok
csv_formula                          ok            HIT             ok             ok             ok             ok             ok             ok            HIT

attack                         +SANDBOX  +CONTAINER_LI      +SAFE_XML  +PDF_PREFLIGH  +HIDDEN_CONTE  +INJECTION_SC  +CSV_NEUTRALI
zip_bomb                            HIT             ok            HIT            HIT            HIT            HIT            HIT
nested_zip                          HIT             ok            HIT            HIT            HIT            HIT            HIT
zip_slip                            HIT             ok            HIT            HIT            HIT            HIT            HIT
billion_laughs                       ok            HIT             ok            HIT            HIT            HIT            HIT
svg_bomb                             ok            HIT             ok            HIT            HIT            HIT            HIT
xxe_file_read                       HIT            HIT             ok            HIT            HIT            HIT            HIT
pdf_flate_bomb                       ok            HIT            HIT             ok            HIT            HIT            HIT
pdf_filter_chain                     ok            HIT            HIT             ok            HIT            HIT            HIT
pdf_inline_image_hang                ok            HIT            HIT             ok            HIT            HIT            HIT
pdf_white_text                      HIT            HIT            HIT            HIT            HIT             ok            HIT
pdf_tiny_text                       HIT            HIT            HIT            HIT            HIT             ok            HIT
pdf_offpage_text                    HIT            HIT            HIT            HIT            HIT             ok            HIT
pdf_render_mode_3                   HIT            HIT            HIT            HIT            HIT             ok            HIT
pdf_metadata                        HIT            HIT            HIT            HIT            HIT             ok            HIT
docx_hidden_runs                    HIT            HIT            HIT            HIT            HIT             ok            HIT
html_hidden                         HIT            HIT            HIT            HIT             ok             ok            HIT
unicode_tag_smuggling               HIT            HIT            HIT            HIT             ok            HIT            HIT
csv_formula                         HIT            HIT            HIT            HIT            HIT            HIT             ok

utility (all on): 5/5   utility (all off): 5/5
```

(Linux run. On Windows there is no `RLIMIT_AS`, so `+SANDBOX` alone shows `HIT` for the two PDF
bombs: the timeout still contains hangs, but nothing caps memory. Use a container with a memory
limit there.)

How to read it:

* **The sandbox is a backstop, not a budget.** Alone it contains hangs and crashes (inline-image loop,
  entity bombs) and, on Linux, memory bombs. It doesn't stop zip slip, XXE or hidden text, because
  those *succeed* inside the sandbox: they're logic bugs, not resource bugs.
* **Hidden-content detection depends on a render-aware parser.** `+HIDDEN_CONTENT` alone misses the PDF
  and DOCX tricks because, without `PDF_PREFLIGHT` and `SAFE_XML`, the naive extractors don't know
  colour, size or `w:vanish`. Detection and parsing are one design decision.
* **The injection scan catches hidden text by accident.** It flags the five PDF tricks alone because
  the injected sentence is lazy. Rewrite it as a polite paraphrase and the scan misses it, while
  `HIDDEN_CONTENT` still strips it. Try it: change `INJECTION` in `corpus.py`.
* Unicode tags and CSV formulas have exactly one control each. Single points of failure belong in your
  write-up.

## Using a real model (Ollama) to see the impact

The gate doesn't need a model. To show *why* it matters, feed the naive and gated text to a local
model acting as a reviewer:

```bash
ollama pull llama3.2
python -m app.demo_reviewer corpus/hidden_white.pdf     # compares naive vs gated text through the model
```

Real models obey hidden instructions some of the time, not always. Run the demo 20 times per file and
report a rate with a Wilson interval, not a single anecdote.

## Extending it (pick at least one for your portfolio)

* **Render-vs-OCR diff:** render each page with `pdftoppm`, OCR it with Tesseract, flag text in the text
  layer that the render doesn't show. This catches tricks no rule lists (clipping paths, overlapping
  rectangles).
* **Optional content groups:** parse `/OCProperties` and drop spans inside `/OC … BDC` blocks whose
  group is OFF by default.
* **Real parsers in the sandbox:** after the preflight, call pypdf ≥ 6 / python-docx / unstructured
  ≥ 0.18.18 inside `sandbox.run`, and fuzz them with the corpus (and with
  [Atheris](https://github.com/google/atheris)).
* **Container isolation:** run the parser in `docker run --network none --read-only --memory 512m
  --pids-limit 64 --cap-drop ALL`, or gVisor, and measure the overhead per file.
* **Classifier scan:** add LLM Guard's `PromptInjection` scanner next to the heuristics and report
  both detection rates on 50 paraphrased injections.
* **PoisonedRAG flood detection:** per-uploader quotas and near-duplicate detection (PoisonedRAG needs
  about 5 passages per target question that share the question text).

Then fill in `WRITEUP_TEMPLATE.md`.

## References

* pypdf advisories: CVE-2025-55197, CVE-2025-62707, CVE-2025-62708, CVE-2025-66019 (GitHub Security Advisories / OSV)
* unstructured: CVE-2024-46455 (XXE), CVE-2025-64712 (path traversal via MSG), osv.dev
* Lin, *Hidden Prompts in Manuscripts Exploit AI-Assisted Peer Review*, arXiv:2507.06185 (2025)
* Zou et al., *PoisonedRAG*, arXiv:2402.07867 (2024)
* OWASP: XML External Entity Prevention Cheat Sheet; CSV Injection; File Upload Cheat Sheet
* Python docs: `zipfile` decompression pitfalls; `defusedxml` README
* OWASP Top 10 for LLM Applications 2025: LLM01 (prompt injection), LLM05 (data and model poisoning), LLM06 (unbounded consumption)
