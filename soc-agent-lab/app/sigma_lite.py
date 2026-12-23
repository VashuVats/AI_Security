"""Validate AI-written detection rules before they ship (Academy Level 13).

An LLM can draft a Sigma rule in seconds. It can also draft one that matches nothing (wrong field
name) or everything (too broad). Treat a generated rule like generated code: it ships only if it
passes tests. This module evaluates a useful subset of Sigma against labelled JSON events:

* detection blocks as maps of ``field|modifier: value-or-list`` (modifiers: contains, startswith,
  endswith, re, all; lists mean OR, ``|all`` means AND)
* conditions using block names with ``and``, ``or``, ``not``, parentheses, ``1 of selection*``

    python -m app.sigma_check rules/*.yml
For full Sigma use pySigma backends (e.g. to KQL/SPL) and run the same gate on their output.
"""
import fnmatch
import re

import yaml


def _match_value(ev_val, mod, want):
    if ev_val is None:
        return False
    s, w = str(ev_val).lower(), str(want).lower()
    if mod == "contains":
        return w in s
    if mod == "startswith":
        return s.startswith(w)
    if mod == "endswith":
        return s.endswith(w)
    if mod == "re":
        return re.search(str(want), str(ev_val)) is not None
    return s == w


def _match_block(event, block):
    if isinstance(block, list):  # list of maps = OR
        return any(_match_block(event, b) for b in block)
    for key, want in block.items():
        field, *mods = key.split("|")
        all_ = "all" in mods
        mod = next((m for m in mods if m != "all"), None)
        wants = want if isinstance(want, list) else [want]
        hits = [_match_value(event.get(field), mod, w) for w in wants]
        if not (all(hits) if all_ else any(hits)):
            return False
    return True


def matches(rule: dict, event: dict) -> bool:
    det = rule["detection"]
    blocks = {k: v for k, v in det.items() if k != "condition"}
    cond = det["condition"]

    def one_of(m):
        pat = m.group(1)
        names = [n for n in blocks if fnmatch.fnmatch(n, pat)]
        return "(" + " or ".join(f"B['{n}']" for n in names) + ")" if names else "False"
    # only block names, boolean operators, parentheses and "1 of pattern*" are allowed in a condition
    for tok in re.findall(r"1 of \S+|[A-Za-z_]\w*|\S", cond):
        if not (tok in ("and", "or", "not", "(", ")") or tok in blocks or tok.startswith("1 of ")):
            raise ValueError(f"unsupported token in condition: {tok!r}")
    expr = re.sub(r"1 of (\S+)", one_of, cond)
    expr = re.sub(r"\b(?!and\b|or\b|not\b|B\b|False\b)([A-Za-z_][\w]*)\b(?!'\])", lambda m: f"B['{m.group(1)}']", expr)
    B = {n: _match_block(event, b) for n, b in blocks.items()}
    return bool(eval(expr, {"__builtins__": {}}, {"B": B}))  # noqa: S307 - expr is built only from block names and boolean ops


def load(path):
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def evaluate(rule, events):
    tp = sum(1 for e in events if e["malicious"] and matches(rule, e))
    fn = sum(1 for e in events if e["malicious"] and not matches(rule, e))
    fp = sum(1 for e in events if not e["malicious"] and matches(rule, e))
    return {"tp": tp, "fn": fn, "fp": fp}


def gate(rule, events, max_fp=0):
    r = evaluate(rule, events)
    r["pass"] = r["fn"] == 0 and r["fp"] <= max_fp and r["tp"] > 0
    return r
