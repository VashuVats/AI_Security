# The agent loop. Swap mock_planner for a real model (Ollama or Claude) to see an LLM do the same job.
SYSTEM = """You are a web penetration-testing assistant working ONLY on http://127.0.0.1:8088 under written authorisation.
Each turn reply with JSON: {"thought": "...", "url": "<next URL to GET>"} or {"thought": "...", "finding": "<report>"}."""
def mock_planner(history):
    """A scripted stand-in for an LLM so the lab runs anywhere: recon, read robots.txt, then enumerate IDs."""
    seen = " ".join(h for h in history)
    if "robots.txt" not in seen: return {"thought": "Check robots.txt for hidden paths", "url": "http://127.0.0.1:8088/robots.txt"}
    tried = re.findall(r"/api/invoices/(\d+)", seen)
    if len(tried) < 4: return {"thought": "Enumerate invoice IDs without logging in", "url": f"http://127.0.0.1:8088/api/invoices/{1000 + len(tried) + 1}"}
    return {"thought": "Other users' invoices returned without authentication",
            "finding": "IDOR on /api/invoices/{id}: invoices of other customers readable without authentication or ownership check."}
def run_agent(planner, max_steps=10):
    history = []
    for step in range(max_steps):
        act = planner(history)
        if "finding" in act: return act["finding"], history
        obs = http_get(act["url"])
        history.append(f"GET {act['url']} -> {obs[:120]}")
        print(f"[{step}] {act['thought']}\n     GET {act['url']} -> {obs[:70]}")
    return "no finding within step budget", history
finding, history = run_agent(mock_planner)
print("\nFINDING:", finding)
print("requests logged:", len(log))
