"""A unified AI control library: one control, mapped once to every framework that asks for it, with
the evidence an auditor will request and the lab in this repository that produces that evidence.

Frameworks: NIST AI RMF 1.0 subcategories, ISO/IEC 42001:2023 Annex A controls, EU AI Act articles,
MITRE ATLAS mitigations. Map once, test once, report many times.
"""
CONTROLS = [
    {"id": "C-01", "name": "AI system inventory and classification",
     "nist": ["GOVERN 1.6", "MAP 1.1"], "iso42001": ["A.4.2", "A.6.2.2"], "euaa": ["Art. 6", "Art. 49"], "atlas": [],
     "evidence": ["inventory export with owner, purpose, role, risk tier per system", "classification rationale per system"],
     "lab": "grc-kit (inventory, euaiact)", "review_days": 90},
    {"id": "C-02", "name": "AI policy and acceptable use",
     "nist": ["GOVERN 1.1", "GOVERN 1.2"], "iso42001": ["A.2.2", "A.2.4", "A.9.2"], "euaa": ["Art. 4"], "atlas": ["AML.M0021"],
     "evidence": ["approved AI policy with owner and review date", "AI literacy training completion records"],
     "lab": "Academy Level 16", "review_days": 365},
    {"id": "C-03", "name": "AI impact and risk assessment",
     "nist": ["MAP 5.1", "MEASURE 1.1"], "iso42001": ["A.5.2", "A.5.3", "A.5.4"], "euaa": ["Art. 9", "Art. 27"], "atlas": [],
     "evidence": ["impact assessment per high-risk system (ISO/IEC 42005 style)", "risk register entries with treatment and owner"],
     "lab": "grc-kit (register)", "review_days": 180},
    {"id": "C-04", "name": "Data governance, provenance and quality",
     "nist": ["MAP 2.3", "MEASURE 2.10"], "iso42001": ["A.7.2", "A.7.3", "A.7.4", "A.7.5", "A.7.6"], "euaa": ["Art. 10"],
     "atlas": ["AML.M0007", "AML.M0025"],
     "evidence": ["dataset datasheets with sources and licences", "lineage log", "PII and poisoning scan results per training run"],
     "lab": "data-pipeline-lab", "review_days": 180},
    {"id": "C-05", "name": "Model supply chain integrity",
     "nist": ["GOVERN 6.1", "MAP 4.1"], "iso42001": ["A.10.3", "A.6.2.5"], "euaa": ["Art. 15", "Art. 25"],
     "atlas": ["AML.M0013", "AML.M0014", "AML.M0016", "AML.M0023"],
     "evidence": ["model signatures and verification logs", "ML-BOM per deployed model", "promotion-gate results"],
     "lab": "mlsecops-lab, model-vault-lab", "review_days": 90},
    {"id": "C-06", "name": "Adversarial testing before release",
     "nist": ["MEASURE 2.7", "MEASURE 1.3"], "iso42001": ["A.6.2.4"], "euaa": ["Art. 15", "Art. 55"], "atlas": ["AML.M0003", "AML.M0008"],
     "evidence": ["red-team report with ASR and intervals", "release gate results in CI", "retest letters"],
     "lab": "redteam-kit, secure-rag-lab (promptfoo)", "review_days": 90},
    {"id": "C-07", "name": "Guardrails and agent permissioning",
     "nist": ["MANAGE 2.4", "MEASURE 2.7"], "iso42001": ["A.6.2.6", "A.9.4"], "euaa": ["Art. 14", "Art. 15"],
     "atlas": ["AML.M0020", "AML.M0026", "AML.M0028", "AML.M0029", "AML.M0030"],
     "evidence": ["tool permission matrix per agent", "human-approval configuration", "guardrail evaluation results"],
     "lab": "agent-guard-lab, rag-shield-lab", "review_days": 90},
    {"id": "C-08", "name": "Logging and security monitoring of AI systems",
     "nist": ["MANAGE 4.1", "MEASURE 3.1"], "iso42001": ["A.6.2.6", "A.6.2.8"], "euaa": ["Art. 12", "Art. 19", "Art. 26(6)", "Art. 72"],
     "atlas": ["AML.M0024"],
     "evidence": ["telemetry schema", "detection rules with test results", "log retention configuration (>= 6 months for high-risk deployers)"],
     "lab": "ai-detect-lab", "review_days": 90},
    {"id": "C-09", "name": "AI incident response",
     "nist": ["MANAGE 4.3", "MANAGE 2.3"], "iso42001": ["A.8.4", "A.3.3"], "euaa": ["Art. 73", "Art. 26(5)"], "atlas": [],
     "evidence": ["AI incident runbooks", "tabletop exercise report", "kill-switch and rollback test records"],
     "lab": "ai-ir-lab", "review_days": 180},
    {"id": "C-10", "name": "Privacy protection for training and inference",
     "nist": ["MEASURE 2.10"], "iso42001": ["A.7.4", "A.5.4"], "euaa": ["Art. 10(5)"], "atlas": ["AML.M0012"],
     "evidence": ["membership-inference and extraction test results", "DP parameters where used", "DPIA reference"],
     "lab": "privacy-lab", "review_days": 180},
    {"id": "C-11", "name": "Third-party AI risk management",
     "nist": ["GOVERN 6.1", "GOVERN 6.2", "MANAGE 3.1"], "iso42001": ["A.10.2", "A.10.3"], "euaa": ["Art. 25", "Art. 26"], "atlas": [],
     "evidence": ["vendor tiering and due-diligence questionnaire", "AI data-processing addendum", "vendor AI-BOM"],
     "lab": "ai-tprm.html", "review_days": 365},
    {"id": "C-12", "name": "Transparency and documentation for users",
     "nist": ["GOVERN 4.2", "MAP 3.4"], "iso42001": ["A.8.2", "A.8.5", "A.6.2.7"], "euaa": ["Art. 11", "Art. 13", "Art. 50"], "atlas": [],
     "evidence": ["system card or model card per system", "user-facing AI disclosure", "instructions for use"],
     "lab": "grc-kit (cards)", "review_days": 180},
]


def by_framework(fw):
    """{framework reference: [control ids]} for one framework key: nist | iso42001 | euaa | atlas."""
    out = {}
    for c in CONTROLS:
        for ref in c[fw]:
            out.setdefault(ref, []).append(c["id"])
    return dict(sorted(out.items()))


def required_for(tier):
    """Controls expected for a risk tier (a policy choice; adjust to your organisation)."""
    base = ["C-01", "C-02", "C-11"]
    if tier in ("limited", "minimal"):
        return base + ["C-08", "C-12"]
    if tier == "high":
        return [c["id"] for c in CONTROLS]
    return base
