"""The production control plane an AI incident responder needs, in miniature.

Every class here is a containment or recovery lever. If your real platform lacks one of them,
that is a finding for the post-incident review, not something to improvise at 3 a.m.

  AuditLog      hash-chained, append-only: the evidence you will rely on
  ModelRegistry versions, digests, signatures, stages, quarantine, rollback to last-known-good
  Switches      global kill switch, per-tool and per-tenant switches, degraded modes
  TokenVault    delegated credentials per agent, revocable in one call
  KnowledgeBase RAG documents and agent memory with source tags, snapshots and quarantine
"""
import hashlib
import hmac
import json

SIGNING_KEY = b"lab-only-registry-signing-key"     # stands in for a KMS / Sigstore identity


class Clock:
    """Simulated minutes since the incident began, so 'time to contain' is measurable."""
    def __init__(self):
        self.t = 0

    def tick(self, minutes=1):
        self.t += minutes
        return self.t


class AuditLog:
    def __init__(self, clock):
        self.clock, self.entries = clock, []

    def append(self, actor, action, **detail):
        prev = self.entries[-1]["hash"] if self.entries else "0" * 64
        body = {"t": self.clock.t, "actor": actor, "action": action, "detail": detail, "prev": prev}
        body["hash"] = hashlib.sha256(json.dumps(body, sort_keys=True, default=str).encode()).hexdigest()
        self.entries.append(body)
        return body

    def verify(self):
        """Return index of the first tampered entry, or -1 if the chain is intact."""
        prev = "0" * 64
        for i, e in enumerate(self.entries):
            body = {k: v for k, v in e.items() if k != "hash"}
            if e["prev"] != prev or hashlib.sha256(json.dumps(body, sort_keys=True, default=str).encode()).hexdigest() != e["hash"]:
                return i
            prev = e["hash"]
        return -1

    def find(self, action=None, **match):
        return [e for e in self.entries if (action is None or e["action"] == action)
                and all(e["detail"].get(k) == v for k, v in match.items())]


def digest(blob: bytes) -> str:
    return hashlib.sha256(blob).hexdigest()


def sign(d: str) -> str:
    return hmac.new(SIGNING_KEY, d.encode(), hashlib.sha256).hexdigest()


class ModelRegistry:
    def __init__(self, audit):
        self.audit, self.versions, self.prod, self.history = audit, {}, None, []

    def register(self, name, blob: bytes, behaviour, signed=True):
        d = digest(blob)
        self.versions[name] = {"digest": d, "sig": sign(d) if signed else None, "blob": blob,
                               "behaviour": behaviour, "status": "registered"}
        self.audit.append("ci", "model.register", version=name, digest=d)

    def verify(self, name):
        v = self.versions[name]
        return v["sig"] is not None and hmac.compare_digest(v["sig"], sign(digest(v["blob"])))

    def promote(self, name, actor="ci"):
        if self.versions[name]["status"] == "quarantined":
            raise PermissionError(f"{name} is quarantined")
        if not self.verify(name):
            raise PermissionError(f"{name} failed signature/digest verification")
        if self.prod:
            self.history.append(self.prod)
        self.prod = name
        self.versions[name]["status"] = "prod"
        self.audit.append(actor, "model.promote", version=name, digest=self.versions[name]["digest"])

    def quarantine(self, name, actor, reason):
        self.versions[name]["status"] = "quarantined"
        self.audit.append(actor, "model.quarantine", version=name, reason=reason)

    def rollback(self, actor):
        """Back to the most recent previous prod version that is not quarantined and still verifies."""
        while self.history:
            cand = self.history.pop()
            if self.versions[cand]["status"] != "quarantined" and self.verify(cand):
                self.prod = cand
                self.versions[cand]["status"] = "prod"
                self.audit.append(actor, "model.rollback", version=cand, digest=self.versions[cand]["digest"])
                return cand
        raise RuntimeError("no last-known-good version available")


class Switches:
    MODES = ("normal", "no_tools", "read_only", "static_fallback", "off")

    def __init__(self, audit):
        self.audit, self.mode, self.tools_off, self.tenants_off = audit, "normal", set(), set()
        self.blocked_patterns = []

    def set_mode(self, mode, actor, reason):
        assert mode in self.MODES
        self.mode = mode
        self.audit.append(actor, "switch.mode", mode=mode, reason=reason)

    def kill_tool(self, tool, actor, reason):
        self.tools_off.add(tool)
        self.audit.append(actor, "switch.kill_tool", tool=tool, reason=reason)

    def block_pattern(self, pattern, actor, reason):
        self.blocked_patterns.append(pattern.lower())
        self.audit.append(actor, "switch.block_pattern", pattern=pattern, reason=reason)


class TokenVault:
    def __init__(self, audit):
        self.audit, self.tokens = audit, {}

    def issue(self, agent, scope):
        tok = digest(f"{agent}{scope}{len(self.tokens)}".encode())[:24]
        self.tokens[tok] = {"agent": agent, "scope": scope, "valid": True}
        return tok

    def valid(self, tok):
        return self.tokens.get(tok, {}).get("valid", False)

    def revoke_agent(self, agent, actor):
        n = 0
        for t in self.tokens.values():
            if t["agent"] == agent and t["valid"]:
                t["valid"], n = False, n + 1
        self.audit.append(actor, "token.revoke_agent", agent=agent, revoked=n)
        return n


class KnowledgeBase:
    def __init__(self, audit):
        self.audit, self.docs, self.snapshots = audit, {}, {}

    def add(self, doc_id, text, source, actor="ingest"):
        self.docs[doc_id] = {"text": text, "source": source, "quarantined": False}
        self.audit.append(actor, "kb.add", doc_id=doc_id, source=source)

    def snapshot(self, name):
        self.snapshots[name] = json.loads(json.dumps(self.docs))
        self.audit.append("scheduler", "kb.snapshot", name=name, docs=len(self.docs))

    def restore(self, name, actor):
        self.docs = json.loads(json.dumps(self.snapshots[name]))
        self.audit.append(actor, "kb.restore", name=name, docs=len(self.docs))

    def quarantine_source(self, source, actor):
        hit = [d for d, v in self.docs.items() if v["source"] == source and not v["quarantined"]]
        for d in hit:
            self.docs[d]["quarantined"] = True
        self.audit.append(actor, "kb.quarantine_source", source=source, docs=hit)
        return hit

    def search(self, query):
        q = set(query.lower().split())
        return [d for d, v in self.docs.items() if not v["quarantined"] and q & set(v["text"].lower().split())]
