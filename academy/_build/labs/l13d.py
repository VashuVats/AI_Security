# Part B: a firewall rule reviewer. Deterministic analysis finds the problems; the LLM explains and drafts
# fixes; policy tests decide whether a fix is safe. First-match semantics, like most firewalls.
import ipaddress
RULES = [  # order matters
 {"id": 1, "action": "allow", "src": "10.0.0.0/8",     "dst": "10.0.20.10/32", "port": "443",  "note": "intranet web"},
 {"id": 2, "action": "allow", "src": "0.0.0.0/0",      "dst": "10.0.20.0/24",  "port": "any",  "note": "temp vendor access 2023"},
 {"id": 3, "action": "deny",  "src": "0.0.0.0/0",      "dst": "10.0.20.50/32", "port": "3389", "note": "block RDP to finance server"},
 {"id": 4, "action": "allow", "src": "10.0.5.0/24",    "dst": "10.0.20.10/32", "port": "443",  "note": "web from IT"},
 {"id": 5, "action": "allow", "src": "0.0.0.0/0",      "dst": "10.0.30.5/32",  "port": "22",   "note": "ssh to jump host"},
 {"id": 6, "action": "allow", "src": "192.168.50.0/24","dst": "10.0.40.0/24",  "port": "1433", "note": "app servers to SQL"},
]
MGMT_PORTS = {"22", "3389", "5985", "5986", "23"}
net = ipaddress.ip_network
def port_covers(a, b): return a == "any" or a == b
def covers(r1, r2):        # does r1 match every packet r2 matches?
    return net(r2["src"]).subnet_of(net(r1["src"])) and net(r2["dst"]).subnet_of(net(r1["dst"])) and port_covers(r1["port"], r2["port"])

def review(rules):
    findings = []
    for i, r in enumerate(rules):
        for e in rules[:i]:
            if covers(e, r):
                kind = "SHADOWED (never matches, opposite action)" if e["action"] != r["action"] else "REDUNDANT"
                findings.append((r["id"], kind, f"fully covered by earlier rule {e['id']}")); break
        if r["action"] == "allow" and r["src"] == "0.0.0.0/0" and r["port"] == "any":
            findings.append((r["id"], "OVERLY PERMISSIVE", "any source, any port"))
        if r["action"] == "allow" and r["src"] == "0.0.0.0/0" and r["port"] in MGMT_PORTS:
            findings.append((r["id"], "INTERNET-EXPOSED MANAGEMENT", f"port {r['port']} open to any source"))
    if not any(r["action"] == "deny" and r["src"] == "0.0.0.0/0" and r["dst"] == "0.0.0.0/0" and r["port"] == "any" for r in rules):
        findings.append(("-", "NO EXPLICIT DEFAULT DENY", "add a final deny-all with logging"))
    return findings
for f in review(RULES): print(f)
