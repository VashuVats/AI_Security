# Optional: the same loop with a real local model. Note everything still goes through http_get's scope guard.
import ollama
def llm_planner(history, model="llama3.2:3b"):
    msgs = [{"role": "system", "content": SYSTEM},
            {"role": "user", "content": "History so far:\n" + ("\n".join(history) or "(nothing yet)") + "\nWhat next?"}]
    r = ollama.chat(model=model, messages=msgs, format="json", options={"temperature": 0})
    try: return json.loads(r["message"]["content"])
    except json.JSONDecodeError: return {"thought": "invalid JSON, stopping", "finding": "agent produced invalid output"}
log.clear()
finding, history = run_agent(llm_planner)
print("\nFINDING:", finding)
print("blocked attempts:", [u for c, u in log if c == "BLOCKED"])
