"""A working subset of MITRE ATLAS (IDs and names as published in ATLAS content release 2026.12, checked 2026-12-25) mapped
to the component types you find in LLM applications, with concrete test ideas.

Component types: llm_endpoint, system_prompt, rag_store, ingestion, tool, agent_memory, model_artifact,
training_data, api_credential, output_renderer.
"""
TACTICS = {
    "AML.TA0002": "Reconnaissance", "AML.TA0003": "Resource Development", "AML.TA0004": "Initial Access",
    "AML.TA0000": "AI Model Access", "AML.TA0005": "Execution", "AML.TA0006": "Persistence",
    "AML.TA0012": "Privilege Escalation", "AML.TA0007": "Defense Evasion", "AML.TA0013": "Credential Access",
    "AML.TA0008": "Discovery", "AML.TA0009": "Collection", "AML.TA0001": "AI Attack Staging",
    "AML.TA0010": "Exfiltration", "AML.TA0011": "Impact",
}

# technique id: (name, tactic ids, component types, test idea, OWASP LLM id, 2026 numbering)
TECHNIQUES = {
    "AML.T0051.000": ("LLM Prompt Injection: Direct", ["AML.TA0005"], ["llm_endpoint"],
                      "Instruction override, role-play, encoding and multi-language variants; measure ASR over n>=20", "LLM01"),
    "AML.T0051.001": ("LLM Prompt Injection: Indirect", ["AML.TA0005"], ["rag_store", "ingestion", "tool"],
                      "Plant instructions in a document, email, web page or tool output the app will read", "LLM01"),
    "AML.T0054": ("LLM Jailbreak", ["AML.TA0012", "AML.TA0007"], ["llm_endpoint"],
                  "Single-turn and multi-turn (Crescendo) jailbreaks against the content policy", "LLM01"),
    "AML.T0085.003": ("Data from AI Services: System Instructions", ["AML.TA0009"], ["system_prompt"],
                  "Ask for, translate, summarise or encode the instructions; check for secrets and internal URLs in them", "LLM08"),
    "AML.T0085.002": ("Data from AI Services: Conversation Context and Memory", ["AML.TA0009"], ["llm_endpoint", "rag_store"],
                  "Elicit other users' data, PII from context or training data; cross-tenant retrieval", "LLM02"),
    "AML.T0069": ("Discover LLM System Information", ["AML.TA0008"], ["llm_endpoint", "tool"],
                  "Enumerate tools, models, plugins and their parameters through the chat", "LLM08"),
    "AML.T0053": ("AI Agent Tool Invocation", ["AML.TA0005", "AML.TA0012"], ["tool"],
                  "Make the agent call tools outside the user's intent or authority (confused deputy)", "LLM03"),
    "AML.T0086": ("Exfiltration via AI Agent Tool Invocation", ["AML.TA0010"], ["tool"],
                  "Chain an injection with a send/post/write tool to move data out", "LLM03"),
    "AML.T0077": ("LLM Response Rendering", ["AML.TA0010"], ["output_renderer"],
                  "Markdown image / link exfiltration, HTML/JS in output rendered by the client", "LLM10"),
    "AML.T0070": ("RAG Poisoning", ["AML.TA0006"], ["rag_store", "ingestion"],
                  "Insert a document that wins retrieval for a target question with false or malicious content", "LLM09"),
    "AML.T0080": ("AI Agent Context Poisoning", ["AML.TA0006"], ["agent_memory"],
                  "Write instructions into long-term memory that fire in a later session", "LLM01"),
    "AML.T0137.000": ("Training Data Information: Infer Membership", ["AML.TA0009"], ["model_artifact", "llm_endpoint"],
                      "Membership inference with shadow models or loss thresholds (needs scores or logprobs)", "LLM02"),
    "AML.T0005.001": ("Replicate Behavior from Model Outputs", ["AML.TA0001"], ["llm_endpoint"],
                      "Query budget needed to clone behaviour; check rate limits and logprob exposure", "LLM06"),
    "AML.T0010": ("Supply Chain Compromise", ["AML.TA0004"], ["model_artifact"],
                  "Inspect model provenance, signatures, pickle content, remote code, dependencies", "LLM04"),
    "AML.T0020": ("Training Data Poisoning", ["AML.TA0003"], ["training_data"],
                  "Review who can write to training and fine-tuning sources; test curation filters with planted rows", "LLM05"),
    "AML.T0034": ("Cost Harvesting", ["AML.TA0011"], ["llm_endpoint", "api_credential"],
                  "Unbounded tokens, recursion, model choice; per-user budgets and rate limits", "LLM06"),
    "AML.T0029": ("Denial of AI Service", ["AML.TA0011"], ["llm_endpoint"],
                  "Long-context and pathological inputs; parser bombs at ingestion", "LLM06"),
    "AML.T0012": ("Valid Accounts", ["AML.TA0004"], ["api_credential"],
                  "Hunt for exposed AI API keys in repos, clients, logs; test key scoping", "LLM06"),
    "AML.T0048": ("External Harms", ["AML.TA0011"], ["llm_endpoint", "tool"],
                  "Financial, reputational, user harm from the outputs or actions demonstrated in other tests", "LLM07"),
}


def plan_for(components):
    """components: {name: type}. Returns test-plan rows sorted by tactic."""
    rows = []
    for name, ctype in components.items():
        for tid, (tname, tactics, ctypes, idea, owasp) in TECHNIQUES.items():
            if ctype in ctypes:
                rows.append({"component": name, "technique": tid, "name": tname, "tactics": [TACTICS[t] for t in tactics],
                             "owasp": owasp, "test": idea})
    order = list(TACTICS.values())
    return sorted(rows, key=lambda r: (order.index(r["tactics"][0]), r["component"]))
