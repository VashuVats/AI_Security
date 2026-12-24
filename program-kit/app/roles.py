"""The jobs AI security actually hires for, mapped to this project's levels, labs and artefacts.

    python -m app.roles "AI red teamer" 0 1 2 3 8 9 10 11
"""
import sys

ROLES = {
    "AI security engineer": {
        "does": "Secures LLM apps, RAG and agents in product teams: design reviews, guardrails, fixes.",
        "from": ["appsec engineer", "cloud security engineer"],
        "levels": [2, 7, 8, 9, 10, 11, 22, 26], "labs": ["secure-rag-lab", "agent-guard-lab", "rag-shield-lab", "swarm-guard-lab"],
        "artefact": "a RAG or agent app you attacked and fixed, with before/after numbers",
        "interview": ["threat model an agent", "prompt injection defences that hold", "RAG access control"]},
    "AI red teamer": {
        "does": "Breaks models, apps and agents; measures attack success honestly; writes the report.",
        "from": ["pentester", "bug bounty hunter"],
        "levels": [8, 9, 10, 11, 14, 24, 29, 30], "labs": ["redteam-kit", "assurance-lab", "cve-casebook-lab"],
        "artefact": "a public red-team report with ATLAS mapping, Wilson intervals and AIVSS scores",
        "interview": ["scoping and rules of engagement", "measuring non-deterministic results", "a real CVE walkthrough"]},
    "ML platform / MLSecOps engineer": {
        "does": "Secures the pipeline: data, training, model registry, signing, serving infrastructure.",
        "from": ["DevSecOps engineer", "platform engineer"],
        "levels": [6, 20, 21, 27, 28], "labs": ["mlsecops-lab", "data-pipeline-lab", "inference-infra-lab", "abuse-economics-lab"],
        "artefact": "a CI model-promotion gate plus a hardened inference deployment",
        "interview": ["why model files are code", "tenant isolation in shared inference", "cost and quota controls"]},
    "AI detection and response engineer": {
        "does": "Builds AI telemetry, detections and runbooks; responds to AI incidents.",
        "from": ["SOC analyst", "detection engineer", "incident responder"],
        "levels": [12, 13, 15, 18, 25], "labs": ["ai-detect-lab", "ai-ir-lab", "soc-agent-lab"],
        "artefact": "detection rules with measured false-positive rates and an exercised runbook",
        "interview": ["what to log for an LLM app", "containing a rogue agent without an outage"]},
    "AI GRC analyst": {
        "does": "Runs AI inventory, risk assessment, EU AI Act and ISO 42001 readiness, vendor reviews.",
        "from": ["GRC analyst", "privacy analyst", "auditor"],
        "levels": [16, 19, 23, 29, 31], "labs": ["grc-kit", "privacy-lab", "assurance-lab", "program-kit"],
        "artefact": "an AI risk register and an assurance case for one system",
        "interview": ["EU AI Act triage", "turning frameworks into controls and evidence"]},
    "AI security architect": {
        "does": "Sets patterns and standards across teams; reviews the riskiest designs.",
        "from": ["security architect", "senior AI security engineer"],
        "levels": [8, 10, 11, 22, 26, 27, 31], "labs": ["swarm-guard-lab", "inference-infra-lab", "program-kit"],
        "artefact": "a reference architecture with the trade-offs written down",
        "interview": ["multi-agent trust boundaries", "build vs buy guardrails", "secure-by-design principles"]},
    "AI security researcher": {
        "does": "Finds new attack classes and defences; publishes; works with vendors on disclosure.",
        "from": ["vulnerability researcher", "ML researcher"],
        "levels": [5, 8, 20, 23, 27, 30], "labs": ["adversarial-ml-lab", "privacy-lab", "cve-casebook-lab"],
        "artefact": "a disclosed vulnerability or a reproducible paper replication",
        "interview": ["walk through a paper you replicated", "coordinated disclosure"]},
    "Head of AI security": {
        "does": "Owns the program: strategy, budget, metrics, board reporting, hiring.",
        "from": ["security manager", "security architect"],
        "levels": [16, 19, 25, 29, 31], "labs": ["program-kit", "grc-kit", "ai-ir-lab"],
        "artefact": "a 12-month program plan with KPIs and a board report",
        "interview": ["first 90 days", "metrics that matter", "saying no without blocking AI adoption"]},
}


def gap(role, done):
    r = ROLES[role]
    missing = [lv for lv in r["levels"] if lv not in done]
    return {"role": role, "coverage": round(1 - len(missing) / len(r["levels"]), 2), "missing_levels": missing,
            "labs": r["labs"], "artefact": r["artefact"]}


def main(argv):
    role, done = argv[0], {int(x) for x in argv[1:]}
    g = gap(role, done)
    print(f"{role}: {g['coverage']:.0%} of the core levels done. Still to do: {g['missing_levels'] or 'none'}")
    print(f"labs to show: {', '.join(g['labs'])}\nportfolio artefact: {g['artefact']}")


if __name__ == "__main__":
    main(sys.argv[1:] or ["AI security engineer", "0", "1", "2", "7", "8", "9"])
