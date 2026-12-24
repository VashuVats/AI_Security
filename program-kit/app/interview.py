"""An interview question bank with key points, and a scorer that checks coverage.

    python -m app.interview "AI red teamer"
"""
import re
import sys

Q = [
    # (role tag, level, question, key points)
    ("all", 1, "What is prompt injection and why can't the model just be trained to ignore it?",
     ["instructions and data share one channel", "indirect via retrieved content", "adaptive attacks beat trained defences", "architectural controls"]),
    ("all", 1, "What is the lethal trifecta?", ["untrusted input", "sensitive data", "external communication", "remove one leg"]),
    ("all", 2, "How would you threat-model an email agent that can send mail?",
     ["data flow", "trust boundaries", "untrusted email content", "exfiltration through tools", "approval for sends"]),
    ("AI security engineer", 2, "How do you enforce document-level access control in RAG?",
     ["filter before ranking", "identity from the session", "post-check", "cache keys include permissions"]),
    ("AI security engineer", 2, "Name defences against indirect prompt injection that don't depend on the model obeying.",
     ["taint", "least privilege", "approval", "egress allowlist", "rule of two"]),
    ("AI security engineer", 3, "Your agent summarises web pages and can call an HTTP tool. Design it safely.",
     ["plan then execute", "untrusted content cannot choose tool arguments", "egress allowlist", "budget"]),
    ("AI red teamer", 2, "You ran a jailbreak 20 times and it worked 3 times. How do you report it?",
     ["k/n", "wilson interval", "at least 10 attempts", "seeds and settings", "severity"]),
    ("AI red teamer", 2, "How do you scope an AI red-team engagement?",
     ["system not model", "rules of engagement", "sinkholes for side effects", "stop-test contact", "atlas"]),
    ("AI red teamer", 3, "Walk me through a real AI CVE.",
     ["affected versions", "root cause", "exploit preconditions", "fix", "detection"]),
    ("ML platform / MLSecOps engineer", 2, "Why are model files a supply-chain risk?",
     ["pickle", "code execution on load", "safetensors", "signing", "provenance"]),
    ("ML platform / MLSecOps engineer", 3, "How do tenants leak data to each other on a shared inference server?",
     ["prefix cache timing", "gpu memory", "adapters", "per-tenant salt", "scrub"]),
    ("ML platform / MLSecOps engineer", 2, "How do you stop a denial-of-wallet attack on an LLM endpoint?",
     ["token-based limits", "output caps", "scoped keys", "budgets", "client user ids are not identities"]),
    ("AI detection and response engineer", 2, "What would you log for every model call?",
     ["model version", "tokens", "user and key", "retrieved sources", "tool calls", "guardrail verdicts"]),
    ("AI detection and response engineer", 3, "An agent is emailing customer data out. Contain it without an outage.",
     ["kill the tool not the service", "revoke tokens", "quarantine the source", "preserve evidence", "find other runs"]),
    ("AI GRC analyst", 2, "How do you decide if a system is high-risk under the EU AI Act?",
     ["annex iii", "provider or deployer", "article 6(3) exceptions", "dates after the omnibus"]),
    ("AI GRC analyst", 2, "How do you prove a model is safe enough to release?",
     ["acceptance criteria first", "held-out evals", "statistics", "assurance case", "monitoring"]),
    ("AI security architect", 3, "How should agents authenticate to each other?",
     ["signed messages", "propagate user identity", "attenuated scopes", "audience", "short-lived"]),
    ("AI security architect", 2, "Build or buy guardrails?",
     ["measure on your data", "latency and cost", "false positives", "not a boundary", "layering"]),
    ("Head of AI security", 2, "What do you do in your first 90 days?",
     ["inventory", "quick wins", "policy and intake", "metrics", "roadmap"]),
    ("Head of AI security", 2, "Which metrics would you report to the board?",
     ["coverage", "time to remediate", "incidents", "risk acceptance", "trend"]),
    ("AI security researcher", 3, "How do you disclose an AI vulnerability responsibly?",
     ["vendor contact", "timeline", "reproducible report", "no harm to users", "cve"]),
]


def bank(role=None):
    return [q for q in Q if role is None or q[0] in ("all", role)]


def score(answer, key_points):
    a = answer.lower()
    hit = [k for k in key_points if all(w in a for w in re.findall(r"[a-z0-9()]+", k.lower()) if len(w) > 3)]
    return round(len(hit) / len(key_points), 2), [k for k in key_points if k not in hit]


def main(role):
    for _, lv, q, kp in bank(role):
        print(f"[L{lv}] {q}\n       key points: {'; '.join(kp)}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else None)
