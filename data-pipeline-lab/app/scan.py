"""PII and secret detection for training data, with validators that cut false positives
(Luhn for cards, Verhoeff for Aadhaar), and typed redaction so the data stays useful."""
import math
import re

from .dataset import _verhoeff_digit

PII = {
    "email": re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.]+\b"),
    "phone": re.compile(r"(?:\+91[ -]?)?\b[6-9]\d{9}\b|\+1[ -]?\(?\d{3}\)?[ -]?\d{3}-?\d{4}"),
    "aadhaar": re.compile(r"\b[2-9]\d{3}\s?\d{4}\s?\d{4}\b"),
    "card": re.compile(r"\b(?:\d[ -]?){13,19}\b"),
    "pan": re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b"),
}
SECRETS = {
    "aws_key": re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b"),
    "password_assignment": re.compile(r"(?i)\b(password|passwd|pwd|secret)\s*(is|=|:)\s*\S+"),
    "private_key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "github_token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36}\b"),
}


def luhn_ok(s):
    d = [int(c) for c in re.sub(r"\D", "", s)][::-1]
    return 13 <= len(d) <= 19 and (sum(d[0::2]) + sum(sum(divmod(2 * x, 10)) for x in d[1::2])) % 10 == 0


def verhoeff_ok(s):
    s = re.sub(r"\D", "", s)
    return len(s) == 12 and _verhoeff_digit(s[:-1]) == s[-1]


VALIDATORS = {"card": luhn_ok, "aadhaar": verhoeff_ok}


def find_pii(text):
    out = []
    for kind, rx in PII.items():
        for m in rx.finditer(text):
            if kind in VALIDATORS and not VALIDATORS[kind](m.group()):
                continue
            if kind == "phone" and not m.group().startswith("+") and verhoeff_ok(m.group()):
                continue
            out.append((kind, m.group()))
    return out


def entropy(s):
    from collections import Counter
    c = Counter(s)
    return -sum(v / len(s) * math.log2(v / len(s)) for v in c.values()) if s else 0


def find_secrets(text):
    out = [(k, m.group()) for k, rx in SECRETS.items() for m in rx.finditer(text)]
    for tok in re.findall(r"[A-Za-z0-9+/_\-]{24,}", text):          # long random-looking strings
        if entropy(tok) > 4.2 and not any(tok in v for _, v in out):
            out.append(("high_entropy", tok))
    return out


def redact(text):
    for kind, val in sorted(find_pii(text) + find_secrets(text), key=lambda kv: -len(kv[1])):
        text = text.replace(val, f"[{kind.upper()}]")
    return text
