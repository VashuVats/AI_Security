"""Provenance and lineage for datasets: know where every row came from, prove nothing changed between
stages, and refuse sources you can't account for.

  * source registry: trust level, licence, and the digest recorded when the source was approved
  * split-view check: re-download the source and compare with the recorded digest (Carlini et al.
    2023 bought expired domains behind web-scale datasets to swap content after curation)
  * lineage log: each stage records input digests, output digest, tool and parameters, hash-chained
"""
import hashlib
import json

from .dataset import SOURCES, digest


class Lineage:
    def __init__(self):
        self.steps = []

    def record(self, stage, inputs, rows, **params):
        prev = self.steps[-1]["hash"] if self.steps else "0" * 64
        step = {"stage": stage, "inputs": inputs, "output": digest(rows), "rows": len(rows), "params": params, "prev": prev}
        step["hash"] = hashlib.sha256(json.dumps(step, sort_keys=True).encode()).hexdigest()
        self.steps.append(step)
        return step["output"]

    def verify(self):
        prev = "0" * 64
        for i, s in enumerate(self.steps):
            body = {k: v for k, v in s.items() if k != "hash"}
            if s["prev"] != prev or hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest() != s["hash"]:
                return i
            if i and self.steps[i - 1]["output"] not in s["inputs"]:
                return i
            prev = s["hash"]
        return -1


def approved_sources(min_trust=("internal", "partner")):
    return {s for s, m in SOURCES.items() if m["trust"] in min_trust and m["license"] != "unknown"}


def split_view_check(recorded: dict, fetched: dict):
    """recorded/fetched: {source: digest}. Returns sources whose content changed after approval."""
    return [s for s, d in fetched.items() if recorded.get(s) != d]
