# Optional: let a local model explain the findings for a change ticket (needs Ollama from Level 2).
import json, ollama
prompt = ("You are a senior network security engineer. For each firewall finding below, explain the risk in one "
          "sentence for a change-advisory board and propose a minimal fix as JSON rules in the same schema.\n"
          f"RULES: {json.dumps(RULES)}\nFINDINGS: {json.dumps(review(RULES))}")
r = ollama.chat(model="llama3.2:3b", messages=[{"role": "user", "content": prompt}], options={"temperature": 0})
print(r["message"]["content"])
# Whatever it proposes: paste it into `proposal`, then run review() and run_tests() before anyone deploys it.
