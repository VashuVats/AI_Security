"""Acme's AI inventory. NIST AI RMF GOVERN 1.6 and ISO/IEC 42001 both start here: you can't govern
AI systems you haven't listed. Fictional systems; realistic shapes."""

SYSTEMS = [
    {"id": "AI-001", "name": "HelpBot", "purpose": "internal IT support assistant with RAG and an email tool",
     "role": "deployer", "vendor": "model API (US provider)", "eu_users": True, "area": "internal_productivity",
     "data": ["internal", "personal"], "autonomy": "acts with tools", "affects_individuals": False, "owner": "IT Platform"},
    {"id": "AI-002", "name": "TalentRank", "purpose": "ranks job applicants' CVs for recruiters",
     "role": "deployer", "vendor": "HR SaaS vendor", "eu_users": True, "area": "employment",
     "data": ["personal", "special_category"], "autonomy": "recommends", "affects_individuals": True, "owner": "HR"},
    {"id": "AI-003", "name": "CreditLens", "purpose": "creditworthiness scoring for consumer loans, built in-house",
     "role": "provider", "vendor": None, "eu_users": True, "area": "credit_scoring",
     "data": ["personal", "financial"], "autonomy": "recommends", "affects_individuals": True, "owner": "Retail Risk"},
    {"id": "AI-004", "name": "CopyGen", "purpose": "generates marketing images and text published on the website",
     "role": "deployer", "vendor": "image model API", "eu_users": True, "area": "content_generation",
     "data": ["public"], "autonomy": "human reviews", "affects_individuals": False, "owner": "Marketing"},
    {"id": "AI-005", "name": "ShopAssist", "purpose": "customer-facing chatbot on the e-commerce site",
     "role": "deployer", "vendor": "model API (EU provider)", "eu_users": True, "area": "customer_service",
     "data": ["personal"], "autonomy": "answers only", "affects_individuals": True, "owner": "Digital"},
    {"id": "AI-006", "name": "MoodWatch (proposed)", "purpose": "infers employee emotions from webcam during meetings",
     "role": "deployer", "vendor": "startup", "eu_users": True, "area": "workplace_emotion_recognition",
     "data": ["biometric", "personal"], "autonomy": "monitors", "affects_individuals": True, "owner": "People Analytics"},
]
