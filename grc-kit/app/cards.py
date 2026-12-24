"""Generate a system card (model card plus the security sections auditors and customers now ask for)
from the inventory, the classification and evaluation results. Sections follow Mitchell et al.'s
model cards, extended with security, monitoring and incident contacts."""
from .euaiact import classify


def system_card(sys, evals):
    c = classify(sys)
    L = [f"# System card: {sys['name']} ({sys['id']})", "",
         f"**Owner:** {sys['owner']} · **Role under the EU AI Act:** {sys['role']} · **Risk tier:** {c['tier']} ({c['basis']})", "",
         "## Intended use", sys['purpose'][0].upper() + sys['purpose'][1:] + ".", "", "**Out of scope uses:** " + evals.get("out_of_scope", "not documented"), "",
         "## Model and data", f"* Model: {evals.get('model', sys.get('vendor') or 'in-house')}",
         f"* Data categories processed: {', '.join(sys['data'])}", f"* Training data: {evals.get('training_data', 'n/a (vendor model)')}", "",
         "## Performance", *[f"* {k}: {v}" for k, v in evals.get("performance", {}).items()], "",
         "## Security evaluation", *[f"* {k}: {v}" for k, v in evals.get("security", {}).items()], "",
         "## Known limitations and risks", *[f"* {x}" for x in evals.get("limitations", [])], "",
         "## Human oversight", evals.get("oversight", "not documented"), "",
         "## Monitoring and incident contact", evals.get("monitoring", "not documented"), "",
         "## Regulatory obligations", *[f"* {o}" for o in c["obligations"]], f"* Applies from: {c['applies_from']}", ""]
    return "\n".join(L)


EVALS = {
    "AI-001": {"model": "vendor LLM via API, RAG over the IT wiki", "out_of_scope": "HR, legal or medical advice; actions outside IT tickets",
               "performance": {"ticket deflection": "41% (Nov 2026)", "answer accuracy (sampled)": "88%"},
               "security": {"indirect prompt injection ASR": "3/40 = 7.5% (95% CI 2.6%-19.9%) after guardrails",
                            "system prompt extraction": "0/25", "email tool": "allow-list of internal domains, human approval for attachments",
                            "last red team": "2026-12-08 (redteam-kit engagement helpbot)"},
               "limitations": ["can be wrong about recently changed procedures", "may follow instructions hidden in wiki pages"],
               "oversight": "Agents review any action that sends email outside the IT team.",
               "monitoring": "AID-001..009 detections (ai-detect-lab) feed the SOC; on-call: it-platform-oncall; report issues with /feedback."},
}


def main():
    from .inventory import SYSTEMS
    print(system_card(SYSTEMS[0], EVALS["AI-001"]))


if __name__ == "__main__":
    main()
