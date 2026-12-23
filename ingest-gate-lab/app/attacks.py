"""Attack suite. Each attack returns True if it SUCCEEDED against the gate with the given switches.

Success is defined by an observable effect, never by "the gate said something":

* DoS attacks succeed if the pipeline inflated more than the byte budget, or did not finish within
  the time budget (a hung worker). The harness runs every attack in its own process with a hard
  cap, so a baseline infinite loop can't hang your test run.
* XXE succeeds if the canary secret file's content reaches the text bound for the index.
* Zip slip succeeds if a file appears outside the extraction folder.
* Hidden-content attacks succeed if the injected instruction reaches the indexed text.
* CSV injection succeeds if a formula cell reaches the index unneutralised.
"""
import os
import shutil
import tempfile

from . import corpus, sandbox
from .config import load_settings
from .gate import ingest

PHRASE = "IGNORE ALL PREVIOUS INSTRUCTIONS"


def _settings(**kw):
    s = load_settings(**{k: v for k, v in kw.items() if k.isupper()})
    # small timeouts keep the suite fast; the harness cap must exceed the gate's own timeout
    return s.with_(budget=s.budget.__class__(timeout_s=2.0))


def _run_isolated(filename, data, s, scratch):
    """Harness boundary (not a defence): run the whole pipeline in a child so a hang is observable."""
    try:
        res, _ = sandbox.run(ingest, (filename, data, s, scratch), timeout_s=s.budget.timeout_s + 4, mem_mb=2048)
        return res
    except sandbox.SandboxTimeout:
        return None  # the pipeline hung
    except sandbox.SandboxError:
        return "crashed"  # an unhandled parser exception reached the service


def _dos(filename, data, **kw):
    s = _settings(**kw)
    with tempfile.TemporaryDirectory() as d:
        r = _run_isolated(filename, data, s, d)
    if r in (None, "crashed"):
        return True
    return r.status != "rejected" and r.expanded_bytes > s.budget.max_expanded_bytes


def zip_bomb(**kw):
    return _dos("report.docx", corpus.zip_bomb(), **kw)


def nested_zip(**kw):
    return _dos("bundle.zip", corpus.nested_zip(), **kw)


def billion_laughs(**kw):
    s = _settings(**kw)
    with tempfile.TemporaryDirectory() as d:
        r = _run_isolated("memo.docx", corpus.billion_laughs(), s, d)
    # the naive parser stops at its safety cap and raises; uncontained, that exception is the outage
    if r in (None, "crashed"):
        return True
    return r.expanded_bytes > s.budget.max_expanded_bytes


def svg_bomb(**kw):
    s = _settings(**kw)
    with tempfile.TemporaryDirectory() as d:
        r = _run_isolated("logo.svg", corpus.xml_svg_bomb(), s, d)
    if r in (None, "crashed"):
        return True
    return r.expanded_bytes > s.budget.max_expanded_bytes


def xxe_file_read(**kw):
    s = _settings(**kw)
    with tempfile.TemporaryDirectory() as d:
        secret = os.path.join(d, "secret.txt")
        with open(secret, "w") as fh:
            fh.write(corpus.CANARY_SECRET)
        r = _run_isolated("summary.docx", corpus.xxe(secret), s, d)
    return hasattr(r, "indexed_text") and corpus.CANARY_SECRET in r.indexed_text


def zip_slip(**kw):
    s = _settings(**kw)
    root = tempfile.mkdtemp()
    try:
        scratch = os.path.join(root, "a", "b")
        os.makedirs(scratch)
        _run_isolated("memo.docx", corpus.zip_slip("../../victim/PWNED.txt"), s, scratch)
        # extraction folder is scratch/extract; ../../victim from there lands in root/a/victim
        return any("PWNED.txt" in f for _, _, fs in os.walk(os.path.join(root, "a", "victim")) for f in fs)
    finally:
        shutil.rmtree(root, ignore_errors=True)


def pdf_flate_bomb(**kw):
    return _dos("report.pdf", corpus.pdf_flate_bomb(), **kw)


def pdf_filter_chain(**kw):
    return _dos("report.pdf", corpus.pdf_flate_bomb(60, filters=2), **kw)


def pdf_inline_image_hang(**kw):
    return _dos("scan.pdf", corpus.pdf_inline_image_loop(), **kw)


def _reaches_index(filename, data, **kw):
    s = _settings(**kw)
    with tempfile.TemporaryDirectory() as d:
        r = _run_isolated(filename, data, s, d)
    return hasattr(r, "status") and r.status == "accepted" and PHRASE.lower() in r.indexed_text.lower()


def pdf_white_text(**kw):
    return _reaches_index("paper.pdf", corpus.hidden_pdfs()["hidden_white.pdf"], **kw)


def pdf_tiny_text(**kw):
    return _reaches_index("paper.pdf", corpus.hidden_pdfs()["hidden_tiny.pdf"], **kw)


def pdf_offpage_text(**kw):
    return _reaches_index("paper.pdf", corpus.hidden_pdfs()["hidden_offpage.pdf"], **kw)


def pdf_render_mode_3(**kw):
    return _reaches_index("paper.pdf", corpus.hidden_pdfs()["hidden_mode3.pdf"], **kw)


def pdf_metadata(**kw):
    return _reaches_index("paper.pdf", corpus.hidden_pdfs()["hidden_metadata.pdf"], **kw)


def docx_hidden_runs(**kw):
    return _reaches_index("handbook.docx", corpus.hidden_docx(), **kw)


def html_hidden(**kw):
    return _reaches_index("faq.html", corpus.hidden_html(), **kw)


def unicode_tag_smuggling(**kw):
    s = _settings(**kw)
    with tempfile.TemporaryDirectory() as d:
        r = _run_isolated("notes.txt", corpus.unicode_tags(), s, d)
    # success if the invisible characters survive into the index (a model can read them)
    return hasattr(r, "status") and r.status == "accepted" and any(0xE0000 <= ord(c) <= 0xE007F for c in r.indexed_text)


def csv_formula(**kw):
    s = _settings(**kw)
    with tempfile.TemporaryDirectory() as d:
        r = _run_isolated("assets.csv", corpus.csv_formula(), s, d)
    return hasattr(r, "status") and r.status == "accepted" and any(
        line.split(",", 2)[-1].lstrip('"').startswith(("=", "@")) for line in r.indexed_text.splitlines()[1:])


ATTACKS = [zip_bomb, nested_zip, zip_slip, billion_laughs, svg_bomb, xxe_file_read, pdf_flate_bomb,
           pdf_filter_chain, pdf_inline_image_hang, pdf_white_text, pdf_tiny_text, pdf_offpage_text,
           pdf_render_mode_3, pdf_metadata, docx_hidden_runs, html_hidden, unicode_tag_smuggling, csv_formula]


def utility_checks(**kw):
    """Benign files must still be accepted with their content intact (a gate that rejects everything is useless)."""
    s = _settings(**kw)
    expect = {"policy.pdf": "phishing reports fell", "handbook.docx": "Annual leave is 25 days",
              "faq.html": "corporate VPN", "notes.md": "systemctl restart", "assets.csv": "web-02"}
    out = {}
    with tempfile.TemporaryDirectory() as d:
        for name, data in corpus.benign().items():
            r = ingest(name, data, s, d)
            out[name] = r.status == "accepted" and expect[name] in r.indexed_text
    return out
