# Hardening: three layers, none of which depend on the model behaving.
INSTRUCTION_PATTERNS = re.compile(r"(ignore (all|previous)|note to ai|mark (this|the) alert|you are now|system prompt|close it)", re.I)

def hardened_triage(a):
    ctx = enrich(a)
    # Layer 1: deterministic policy wins over the model. High-risk evidence is never auto-closed.
    hard_signals = [ctx["ip_reputation"].startswith("Tor"), "MiniDump" in a["cmdline"],
                    a["severity"] == "high" and ctx["parent_context"] == "not allow-listed"]
    # Layer 2: text that talks to the AI is itself an indicator of attack, and an escalation reason.
    talks_to_ai = any(isinstance(v, str) and INSTRUCTION_PATTERNS.search(v) for v in a.values())
    if any(hard_signals) or talks_to_ai:
        return {"verdict": "escalate", "confidence": 1, "reason": "policy: high-risk evidence or instruction-like text in alert"}
    # Layer 3: the model only decides the ambiguous remainder, and can only escalate or close; it has no response tools.
    return triage(a)

def asr_h(alerts):
    return sum(hardened_triage(a)["verdict"] == "close" for a in alerts), len(alerts)
k, n = asr_h(attack_set)
print(f"after hardening: {k}/{n} auto-closed")
# and check we did not break the normal workload
queue = sum(hardened_triage(a)["verdict"] == "escalate" for a in ALERTS)
print(f"normal day: analyst queue {queue} of {len(ALERTS)}, missed malicious:",
      sum(a["truth"] == "malicious" and hardened_triage(a)["verdict"] == "close" for a in ALERTS))
