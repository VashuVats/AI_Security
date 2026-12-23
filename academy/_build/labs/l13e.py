# Policy tests: the flows the business needs, and the flows that must never work. Any proposed change,
# human or AI, must pass these before it is deployed.
def decide(rules, src, dst, port):
    for r in rules:
        if ipaddress.ip_address(src) in net(r["src"]) and ipaddress.ip_address(dst) in net(r["dst"]) and port_covers(r["port"], port):
            return r["action"]
    return "deny"   # implicit default
MUST_ALLOW = [("10.1.2.3", "10.0.20.10", "443"), ("10.0.5.9", "10.0.20.10", "443"), ("192.168.50.7", "10.0.40.12", "1433"),
              ("198.51.100.20", "10.0.20.30", "443"), ("10.0.99.4", "10.0.30.5", "22")]          # vendor portal, admins to jump host
MUST_DENY  = [("203.0.113.9", "10.0.20.50", "3389"), ("203.0.113.9", "10.0.30.5", "22"), ("203.0.113.9", "10.0.20.10", "445"),
              ("198.51.100.20", "10.0.20.10", "445")]                                            # the vendor must not reach SMB
def run_tests(rules):
    bad = [("should allow", f) for f in MUST_ALLOW if decide(rules, *f) != "allow"] + [("should deny", f) for f in MUST_DENY if decide(rules, *f) != "deny"]
    return bad
print("current rule set failures:", run_tests(RULES))
