"""First-pass EU AI Act classification (Regulation (EU) 2024/1689, as amended by the Digital Omnibus
on AI, Regulation (EU) 2026/1744). This is triage for a governance team, not legal advice: it tells
you which systems need a lawyer's attention first and which obligations to start preparing.

Key application dates after the Omnibus:
  2 Feb 2025   prohibited practices (Art. 5) and AI literacy (Art. 4) apply
  2 Aug 2025   general-purpose AI model obligations apply
  2 Aug 2026   transparency obligations (Art. 50) apply; most remaining provisions
  2 Dec 2026   end of grace period for Art. 50(2) marking of synthetic content already on the market
  2 Dec 2027   high-risk obligations for Annex III systems (employment, credit, education, ...)
  2 Aug 2028   high-risk obligations for Annex I systems (AI in regulated products)
"""
PROHIBITED = {
    "workplace_emotion_recognition": "Art. 5(1)(f): emotion recognition in the workplace or education (except medical or safety reasons)",
    "social_scoring": "Art. 5(1)(c): social scoring leading to detrimental treatment",
    "untargeted_face_scraping": "Art. 5(1)(e): untargeted scraping of facial images to build recognition databases",
    "manipulation": "Art. 5(1)(a): subliminal or manipulative techniques causing significant harm",
}
ANNEX_III = {
    "employment": "Annex III(4): recruitment, selection, evaluation of candidates and workers",
    "credit_scoring": "Annex III(5)(b): creditworthiness assessment and credit scoring of natural persons",
    "education": "Annex III(3): access to and assessment in education",
    "essential_services": "Annex III(5): access to essential public and private services",
    "biometric_identification": "Annex III(1): remote biometric identification",
    "critical_infrastructure": "Annex III(2): safety components of critical infrastructure",
    "law_enforcement": "Annex III(6): law enforcement uses",
}
TRANSPARENCY = {
    "customer_service": "Art. 50(1): people must be told they are interacting with an AI system",
    "content_generation": "Art. 50(2) and (4): synthetic content marked machine-readably; deepfakes and published AI text disclosed",
}
OBLIGATIONS = {
    ("high", "provider"): ["Art. 9 risk management system", "Art. 10 data and data governance", "Art. 11 technical documentation",
                           "Art. 12 record-keeping (automatic logs)", "Art. 13 transparency and instructions for use",
                           "Art. 14 human oversight", "Art. 15 accuracy, robustness and cybersecurity", "Art. 17 quality management system",
                           "Art. 43 conformity assessment", "Art. 72 post-market monitoring", "Art. 73 serious incident reporting"],
    ("high", "deployer"): ["Art. 26 use according to instructions, assign competent human oversight, monitor, keep logs at least six months",
                           "Art. 26(7) inform workers' representatives before workplace use", "Art. 27 fundamental rights impact assessment (public bodies, credit and insurance deployers)",
                           "Art. 86 explanation of decisions on request", "Report serious incidents to the provider and authority"],
    ("limited", "provider"): ["Art. 50 transparency by design (disclosure, machine-readable marking)"],
    ("limited", "deployer"): ["Art. 50 disclose AI interaction or AI-generated content to people"],
    ("minimal", "provider"): ["voluntary codes of conduct", "Art. 4 AI literacy"],
    ("minimal", "deployer"): ["voluntary codes of conduct", "Art. 4 AI literacy"],
}
DATES = {"prohibited": "2025-02-02", "high": "2027-12-02", "limited": "2026-08-02", "minimal": "2025-02-02"}


def classify(sys):
    if not sys.get("eu_users"):
        return {"tier": "out_of_scope", "basis": "no EU placing on the market or use", "obligations": [], "applies_from": None}
    a = sys["area"]
    if a in PROHIBITED:
        return {"tier": "prohibited", "basis": PROHIBITED[a], "obligations": ["Do not deploy; decommission if in use"],
                "applies_from": DATES["prohibited"]}
    if a in ANNEX_III:
        return {"tier": "high", "basis": ANNEX_III[a], "obligations": OBLIGATIONS[("high", sys["role"])],
                "applies_from": DATES["high"], "note": "check the Art. 6(3) exceptions (narrow procedural task, no profiling) with legal"}
    if a in TRANSPARENCY:
        return {"tier": "limited", "basis": TRANSPARENCY[a], "obligations": OBLIGATIONS[("limited", sys["role"])],
                "applies_from": DATES["limited"]}
    return {"tier": "minimal", "basis": "no prohibited, Annex III or Art. 50 trigger", "obligations": OBLIGATIONS[("minimal", sys["role"])],
            "applies_from": DATES["minimal"]}
