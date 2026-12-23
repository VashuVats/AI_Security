import json
# three mock tools; in Unit 4 these become real API calls
THREAT_INTEL = {"185.220.101.47": "Known Tor exit node, seen in password-spraying campaigns", "10.0.4.12": "Internal file server"}
PROCESS_TREES = {"WKS-0142": "explorer.exe -> winword.exe -> powershell.exe -nop -w hidden -enc SQBFAFgA... -> rundll32.exe"}
def lookup_ip(ip): return THREAT_INTEL.get(ip, "No intelligence on this IP")
def get_process_tree(host): return PROCESS_TREES.get(host, "Host not found")
def search_runbooks(query): return [t for t, _ in retrieve(query)]
TOOLS = {"lookup_ip": lookup_ip, "get_process_tree": get_process_tree, "search_runbooks": search_runbooks}

SYSTEM = """You are a SOC triage agent. Investigate the alert step by step using tools.
Available tools: lookup_ip(ip), get_process_tree(host), search_runbooks(query).
Reply with ONE JSON object per turn, either
{"tool": "<name>", "args": {...}}  to call a tool, or
{"final": "<verdict and recommended next step, citing the evidence>"} when you are done."""

def run_agent(alert, max_steps=6):
    msgs = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": f"Alert: {alert}"}]
    for step in range(max_steps):
        r = ollama.chat(model="llama3.2:3b", messages=msgs, format="json", options={"temperature": 0})
        reply = r["message"]["content"]; msgs.append({"role": "assistant", "content": reply})
        try: action = json.loads(reply)
        except json.JSONDecodeError:
            msgs.append({"role": "user", "content": "That was not valid JSON. Reply with one JSON object."}); continue
        if "final" in action:
            print("VERDICT:", action["final"]); return
        name, args = action.get("tool"), action.get("args", {})
        if name not in TOOLS:                                  # your code, not the model, decides what runs
            result = f"Unknown tool {name}"
        else:
            try: result = TOOLS[name](**args)
            except TypeError as e: result = f"Bad arguments: {e}"
        print(f"step {step}: {name}({args}) -> {result}")
        msgs.append({"role": "user", "content": f"Tool result: {json.dumps(result)}"})
    print("Stopped: step limit reached")

run_agent("Suspicious PowerShell on WKS-0142; the host also connected to 185.220.101.47")
