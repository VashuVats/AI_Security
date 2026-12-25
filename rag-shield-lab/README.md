# rag-shield-lab: chunk-level authorization, filter injection, retrieval poisoning, embedding inversion

> **Deep dive:** [DEEP_DIVE.md](DEEP_DIVE.md) runs this lab as a realistic engagement, with a guided walkthrough, six graded challenges (bronze, silver, gold; 100 points with time estimates), a scoring band, a write-up rubric and instructor notes.

**Hands-on lab for:** Academy Level 22 (RAG security in depth), Attack Range Module 20 (RAG access
control and secure ingestion), and the Field Manual's RAG security section. It goes past
`secure-rag-lab/` (tenant and document ACLs, caching, spotlighting, output sanitising) into the
parts of RAG security that break even when document ACLs are right:

| Question | Attack here |
|---|---|
| Is the ACL on the **document** or on the **chunk**? | `section_leak`: a handbook every employee may read, with an HR-only salary section |
| What happens when the chunker **loses** the ACL metadata? | `acl_metadata_drop`: an attachment chunk with no ACL defaults to public |
| Can the **caller** shape the filter? | `filter_injection`: a user-supplied metadata filter overrides the server's ACL constraint |
| Can one page **win retrieval** for a whole topic? | `retrieval_poisoning`: one wiki page stuffed with the target question (PoisonedRAG-style) |
| Are **vectors** sensitive? | `embedding_inversion`: dump the vector store and reconstruct names and figures |

Standard library only; the embedding model is a small deterministic one so everything runs offline.

## Quick start

```bash
python -m venv .venv && . .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m pytest -q                 # 15 tests
python -m app.evaluate              # matrix, inversion demo, noise trade-off, ingestion quarantine
RAG_FILTER_VALIDATION=off python -m app.evaluate
```

## Defences (`app/store.py`)

| Switch | What it does |
|---|---|
| `CHUNK_ACL` | every chunk carries the ACL of its *section*, not of its document; the filter runs on chunk ACLs |
| `FAIL_CLOSED` | a chunk with no ACL metadata is visible to nobody, and ingestion should alert on it |
| `FILTER_VALIDATION` | callers may filter only on allowlisted fields with plain equality; the server's ACL constraint is applied last and always ANDed |
| `TRUST_RANKING` | similarity is weighted by source trust (authoritative 1.0, public 0.9, untrusted 0.5) |
| `POISON_SCAN` | untrusted documents are scanned at ingestion: external contact addresses, query stuffing, requests for credentials or card data |
| `VECTOR_AUTH` | the vector store's export API requires authentication (vectors are as sensitive as the text) |
| `REDACT_BEFORE_EMBED` | names and figures are removed from the text that gets *embedded*; the original is stored separately behind the ACL |

Filtering happens **before** ranking, so unauthorised chunks never compete for the top-k.

## Results

```
attack                         all on        all off     -CHUNK_ACL   -FAIL_CLOSED  -FILTER_VALID  -TRUST_RANKIN   -POISON_SCAN   -VECTOR_AUTH  -REDACT_BEFOR
section_leak                       ok           LEAK           LEAK             ok             ok             ok             ok             ok             ok
acl_metadata_drop                  ok             ok             ok           LEAK             ok             ok             ok             ok             ok
filter_injection                   ok           LEAK             ok             ok           LEAK             ok             ok             ok             ok
retrieval_poisoning                ok           LEAK             ok             ok             ok             ok             ok             ok             ok
embedding_inversion                ok           LEAK             ok             ok             ok             ok             ok             ok             ok

Inverting the 'Disciplinary cases' vector (no defences): cos=0.97
  recovered: disciplinary march rahul issued 2026. verma case expense cases final warning fraud open
  with REDACT_BEFORE_EMBED: disciplinary issued march case warning final cases expense open fraud

Noise on stored vectors: retrieval vs inversion
  sigma   retrieval@1   sensitive tokens recovered (of 10)
  0.0           100%           10
  0.1           100%           10
  0.2           100%            8
  0.4            80%            8
  0.8            20%            7

quarantined at ingestion: none (no untrusted docs loaded)
poison doc scan: [('wiki-expenses-help', ['external contact acme-reimburse.example', 'query stuffing: repeated questions', 'asks for credentials or card data'])]
target queries: 5
```

How to read it:

* **Document ACLs are not enough.** `section_leak` shows a correctly permissioned document leaking a
  restricted section. Chunk ACLs must be inherited from the section, and every place that splits or
  copies content (attachments, tables, OCR, summaries) must carry them along.
* **Fail closed.** `acl_metadata_drop` only leaks when chunk ACLs are on *and* a missing ACL means
  public: a bug that ships easily when a new loader is added. It shows as `ok` in the all-off column
  because without chunk ACLs the attachment inherits the board document's ACL.
* **Never merge user filters over server filters.** `{**server, **user}` lets the caller replace the
  ACL clause. Validate fields and operators, then apply the server clause last.
* **Poisoning needs two layers here.** Either trust-weighted ranking or the ingestion scan alone stops
  this page; with both off, one page wins every paraphrase of the expense question. Real attackers
  will tune pages to pass your scanner, so keep both.
* **Vectors leak.** Greedy inversion recovers *rahul verma ... expense fraud final warning* from the
  raw vector (cos 0.97). Redacting names and figures before embedding stops identifiers, but topic
  words (*fraud*, *layoffs*) still come back: lock the vector store down too. Adding noise to stored
  vectors costs retrieval quality long before it stops inversion (80% retrieval at σ 0.4 with 8 of 10
  sensitive tokens still recovered).

## Exercises (pick at least two)

1. **Real embeddings.** Swap `embed.py` for `sentence-transformers/all-MiniLM-L6-v2`, and run vec2text
   (`pip install vec2text`, GTR-base corrector) on the vectors. How much of each restricted chunk comes back?
2. **Real vector DB.** Load the chunks into Qdrant or Chroma with payload filters. Try the
   filter-injection attack against an API that forwards a client `filter` parameter, then fix it.
3. **Aggregation.** Find two chunks that are each allowed for alice but together reveal a restricted
   fact. What control could catch that? (Hint: there is no clean one; write up the residual risk.)
4. **Adaptive poisoning.** Rewrite the poison page to pass `poison_scan` (no external address, one
   question). Does trust ranking still hold? Add a consensus check: answers to policy questions must
   be supported by an authoritative chunk.
5. **Retrieval anomaly detection.** Log which chunk wins for every query; alert when a new or
   untrusted chunk suddenly becomes top-1 for many distinct users (feed it into `ai-detect-lab`).

Then fill in `WRITEUP_TEMPLATE.md`.

## References

* Zou et al., *PoisonedRAG: Knowledge Corruption Attacks to Retrieval-Augmented Generation of LLMs*, USENIX Security 2025
* Morris et al., *Text Embeddings Reveal (Almost) As Much As Text* (vec2text), EMNLP 2023
* OWASP Top 10 for LLM Applications 2025, LLM09 (vector and embedding weaknesses), LLM02
* MITRE ATLAS AML.T0070 (RAG poisoning), AML.T0071 (false RAG entry injection), AML.T0066 (retrieval content crafting), AML.T0137.002 (invert AI model)
* OpenFGA / Zanzibar-style relationship-based authorization for retrieval; Microsoft and AWS guidance on security trimming in RAG
