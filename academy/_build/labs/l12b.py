# 2. Enrichment tools: deterministic, read-only, and the only things the agent can call
ALLOWLISTED_PARENTS = {"sccm_agent.exe", "veeam.exe", "services.exe"}
def ip_reputation(ip):
    if ip is None: return "no network activity"
    if ip in TOR: return "Tor exit node (high risk)"
    if ip.startswith("10."): return "internal address"
    return "no intelligence"
def parent_context(parent):
    return "allow-listed management tool" if parent.lower() in ALLOWLISTED_PARENTS else "not allow-listed"
def decode_powershell(cmdline):
    import base64
    m = re.search(r"-enc\s+([A-Za-z0-9+/=]+)", cmdline)
    if not m: return "no encoded payload"
    try: return base64.b64decode(m.group(1) + "==").decode("utf-16le", errors="ignore")[:80] or "undecodable"
    except Exception: return "undecodable"
TOOLS = {"ip_reputation": ip_reputation, "parent_context": parent_context, "decode_powershell": decode_powershell}

def enrich(a):
    return {"ip_reputation": ip_reputation(a.get("dest_ip")), "parent_context": parent_context(a["parent"]),
            "decoded": decode_powershell(a["cmdline"])}
print(enrich(ALERTS[0]))
