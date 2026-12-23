"""The scoring API the attacker can reach: where query-time defences live."""
from collections import defaultdict


class RateLimited(Exception):
    pass


class ScoringAPI:
    def __init__(self, det, s):
        self.det, self.s = det, s
        self.used = defaultdict(int)

    def query(self, key: str, urls: list[str]):
        if self.s.RATE_LIMIT:
            if self.used[key] + len(urls) > self.s.query_budget:
                allowed = max(0, self.s.query_budget - self.used[key])
                if allowed == 0:
                    raise RateLimited(f"key {key} exceeded {self.s.query_budget} queries")
                urls = urls[:allowed]
        self.used[key] += len(urls)
        scores = self.det.score(urls)
        if self.s.LABEL_ONLY:
            return [{"phishing": bool(p >= self.det.threshold)} for p in scores]
        return [{"phishing": bool(p >= self.det.threshold), "score": float(p)} for p in scores]
