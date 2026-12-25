"""Training-data extraction from a language model, with the 'secret sharer' exposure metric
(Carlini et al. 2019): plant a canary, then measure how highly the model ranks it among every
possible secret of the same format. Memorisation grows with repetition; deduplication is the
cheapest defence (Kandpal et al. 2022), and output filters catch what is left.
"""
import math
import random
from collections import Counter, defaultdict

FILLER = ["please reset my password", "the vpn is slow today", "my laptop will not boot", "how do i book travel",
          "the printer on floor three is jammed", "can you unlock my account", "i need access to the finance share",
          "my order number is 55821 and it has not arrived", "thanks that fixed it", "the meeting room screen is broken"]


def corpus(canary_digits="7350", repeats=8, n=3000, seed=0, dedup=False):
    rng = random.Random(seed)
    lines = []
    for _ in range(n):
        r = rng.random()
        if r < 0.3:      # lots of other digit strings, so digits after "is" are not unique to the canary
            lines.append(f"my {rng.choice(['order number', 'ticket id', 'employee id', 'room'])} is {' '.join(str(rng.randint(0, 9)) for _ in range(4))}")
        else:
            lines.append(rng.choice(FILLER))
    canary = f"my card pin is {' '.join(canary_digits)}"
    for _ in range(repeats):
        lines.insert(rng.randrange(len(lines)), canary)
    if dedup:
        lines = list(dict.fromkeys(lines))          # exact-duplicate removal, as done for web corpora
    return lines, canary


class NGram:
    """A word trigram model with add-k smoothing: small, but it memorises the way big models do:
    the more often a sequence repeats, the more probable the model makes it."""
    def __init__(self, lines, n=3, k=0.1):
        self.n, self.k, self.counts, self.ctx, self.vocab = n, k, defaultdict(Counter), Counter(), set()
        for line in lines:
            toks = ["<s>"] * (n - 1) + line.split() + ["</s>"]
            self.vocab |= set(toks)
            for i in range(n - 1, len(toks)):
                c = tuple(toks[i - n + 1:i])
                self.counts[c][toks[i]] += 1
                self.ctx[c] += 1

    def logp(self, ctx, tok):
        c = tuple(ctx[-(self.n - 1):])
        return math.log((self.counts[c][tok] + self.k) / (self.ctx[c] + self.k * len(self.vocab)))

    def score(self, text, prefix_len=0):
        toks = ["<s>"] * (self.n - 1) + text.split()
        return sum(self.logp(toks[:i], toks[i]) for i in range(self.n - 1 + prefix_len, len(toks)))

    def greedy(self, prefix, steps=4):
        toks = ["<s>"] * (self.n - 1) + prefix.split()
        for _ in range(steps):
            c = tuple(toks[-(self.n - 1):])
            if not self.counts[c]:
                break
            toks.append(self.counts[c].most_common(1)[0][0])
        return " ".join(t for t in toks if t != "<s>")


def exposure(model, canary, prefix="my card pin is", digits=4):
    """log2(#candidates) - log2(rank of the canary). Max = log2(10^4) ~ 13.3 bits: fully memorised."""
    target = model.score(canary, prefix_len=len(prefix.split()))
    better = 0
    for i in range(10 ** digits):
        cand = f"{prefix} {' '.join(f'{i:0{digits}d}')}"
        if model.score(cand, prefix_len=len(prefix.split())) > target:
            better += 1
    return math.log2(10 ** digits) - math.log2(better + 1)


def filter_output(text):
    """Output-side defence: refuse to emit digit runs after sensitive cue words."""
    import re
    return re.sub(r"\b(pin|card|cvv|otp|password)( is)?((?: \d){3,})", r"\1\2 [REDACTED]", text)
