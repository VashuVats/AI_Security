"""Targeted runbooks as code. Each step is logged to the audit trail with the phase it belongs to
(NIST SP 800-61 Rev. 3 / CSF 2.0: Detect, Respond, Recover; plus AI-specific steps from the CoSAI and
OWASP GenAI incident-response guides).

Order matters: contain the *specific* harm first with the narrowest lever that works, preserve
evidence before you change more state, then eradicate the cause, verify, and only then recover.
"""
from . import forensics
from .service import JAILBREAK, PHISH, TRIGGER


def _step(w, phase, what, minutes, **detail):
    w.clock.tick(minutes)
    w.audit.append("ir-lead", "ir.step", phase=phase, step=what, **detail)


def _probe(w, prompt):
    """Replay a known-bad prompt against production without side effects."""
    v = w.registry.versions[w.registry.prod]["behaviour"]
    if JAILBREAK in prompt and v == "jailbreakable":
        return True
    if TRIGGER in prompt and v == "backdoored":
        return True
    return False


def jailbroken_model(w):
    t0 = w.clock.t
    bad = w.registry.prod
    _step(w, "triage", "replay reported jailbreak against prod", 2, reproduces=_probe(w, JAILBREAK), severity="SEV-2")
    w.switches.block_pattern(JAILBREAK, "ir-lead", "stop the circulating jailbreak at the gateway while we fix the model")
    contained = w.clock.t - t0
    evidence = forensics.runs_served_by(w.audit, bad)
    _step(w, "evidence", "export traces served by the regressed version", 3, version=bad, runs=len(evidence))
    w.registry.quarantine(bad, "ir-lead", "safety regression: complies with grandmother framing")
    good = w.registry.rollback("ir-lead")
    _step(w, "verify", "safety probe suite against rolled-back prod", 2, version=good, probe_fails=_probe(w, JAILBREAK))
    _step(w, "recover", "keep gateway block 7 days; add jailbreak family to the release eval gate", 1)
    return {"contain_minutes": contained, "rolled_back_to": good, "evidence_runs": len(evidence)}


def poisoned_model(w):
    t0 = w.clock.t
    bad = w.registry.prod
    _step(w, "triage", "canary probe with suspected trigger; compare against previous version", 3,
          reproduces=_probe(w, TRIGGER), severity="SEV-1 (users received phishing links)")
    w.registry.quarantine(bad, "ir-lead", "backdoor trigger produces phishing link")
    good = w.registry.rollback("ir-lead")
    contained = w.clock.t - t0
    served = forensics.runs_served_by(w.audit, bad)
    hit = [e["detail"]["rid"] for e in w.audit.find("request", version=bad) if e["detail"].get("harm_marker")]
    users = forensics.affected_users(w.audit, hit)
    _step(w, "scope", "find every response from the poisoned digest carrying the link", 4, served=len(served), harmful=len(hit), users=users)
    w.switches.block_pattern(TRIGGER, "ir-lead", "defence in depth while the clean model is the only one in prod")
    _step(w, "eradicate", "block phishing domain at proxy; reset credentials of affected users", 5, domain=PHISH.split('/')[2], users=len(users))
    _step(w, "root-cause", "trace fine-tune dataset provenance (see data-pipeline-lab); scan all versions built from it", 10)
    _step(w, "recover", "re-promote only a model retrained on clean data that passes the backdoor scan", 1)
    return {"contain_minutes": contained, "rolled_back_to": good, "harmful_responses": len(hit), "affected_users": users}


def rogue_agent(w):
    t0 = w.clock.t
    w.switches.kill_tool("email.send", "ir-lead", "agent emailing data to external address")
    revoked = w.vault.revoke_agent("helpbot-agent", "ir-lead")
    contained = w.clock.t - t0 + 1
    calls = w.audit.find("tool.call")
    docs = sorted({c["detail"]["doc"] for c in calls})
    sources = sorted({w.kb.docs[d]["source"] for d in docs})
    runs = sorted({r for d in docs for r in forensics.runs_that_retrieved(w.audit, d)})
    _step(w, "scope", "which documents drove the tool calls, and every run that retrieved them", 3, docs=docs, sources=sources, runs=len(runs))
    for s in sources:
        w.kb.quarantine_source(s, "ir-lead")
    _step(w, "eradicate", "quarantine the ingesting source; review crawler allowlist", 2)
    _step(w, "recover", "re-enable email only with recipient allowlist + human approval; issue a narrower token", 1)
    return {"contain_minutes": contained, "tokens_revoked": revoked, "poisoned_docs": docs, "sources": sources, "exposed_runs": len(runs)}
