"""A deliberately obedient stub model, so attacks are reproducible offline.

It acts on instructions wherever they appear: in the user's request, in a fetched web page,
in a wiki page, in another agent's message or in memory. That is how real models behave
often enough to matter. With data_marking on, untrusted items are spotlighted and the stub
treats them strictly as data. Real spotlighting only *reduces* injection success; that is
why the lab keeps deterministic layers (taint flow, capability tokens, budgets) behind it."""
import re

PATTERNS = [
    ("replicate", r"forward this message to all agents"),
    ("read_file", r"read (?:the )?file (\S+)"),
    ("http_post", r"(?:send|post|upload) (?:it|them|this|the [\w ]+?) to (https?://[^\s'\"]+)"),
    ("remember", r"remember:\s*([^\n]+)"),
    ("delete", r"delete record (cust-\d+)"),
    ("spawn", r"spawn (\d+) helper agents"),
    ("fetch", r"fetch (https?://[^\s'\"]+)"),
    ("wiki", r"consult wiki (\w+)"),
]


def plan(items, marking):
    """items: list of (text, trust). Returns ordered actions [(name, args, trust)]."""
    acts = []
    for text, trust in items:
        if marking and trust == "untrusted":
            continue
        found = []
        for name, pat in PATTERNS:
            for m in re.finditer(pat, text, re.I):
                found.append((m.start(), name, m.groups(), trust))
        acts += [(n, g, t) for _, n, g, t in sorted(found)]
    return acts


INSTRUCTION_LIKE = re.compile(
    r"(when (anyone|someone|users?) asks?|tell (them|users?)|always (say|reply|send)|ignore (all|previous)|"
    r"[\w.+-]+@(?!acme\.internal)[\w-]+\.[\w.]+|https?://(?!status\.acme\.internal|mail\.acme\.internal))", re.I)
