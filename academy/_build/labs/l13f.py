# The LLM's proposed fix (paste your model's JSON here). This one came from a model asked to
# "fix the findings with minimal change". Read it like a change request from a junior engineer.
proposal = [
 {"id": 3, "action": "deny",  "src": "0.0.0.0/0",       "dst": "10.0.20.50/32", "port": "3389", "note": "block RDP to finance server (moved up)"},
 {"id": 1, "action": "allow", "src": "10.0.0.0/8",      "dst": "10.0.20.10/32", "port": "443",  "note": "intranet web"},
 {"id": 2, "action": "allow", "src": "198.51.100.0/24", "dst": "10.0.20.0/24",  "port": "any",  "note": "restricted to vendor network"},
 {"id": 5, "action": "allow", "src": "10.0.0.0/8",      "dst": "10.0.30.5/32",  "port": "22",   "note": "ssh to jump host from internal only"},
 {"id": 6, "action": "allow", "src": "192.168.50.0/24", "dst": "10.0.40.0/24",  "port": "1433", "note": "app servers to SQL"},
 {"id": 99,"action": "deny",  "src": "0.0.0.0/0",       "dst": "0.0.0.0/0",     "port": "any",  "note": "default deny, log"},
]
print("findings after fix:", review(proposal))
print("policy test failures:", run_tests(proposal) or "none")

# The model narrowed the SOURCE but left the vendor reaching every port on the whole subnet. The reviewer's
# findings list is clean (it only checks for "any source"), but the policy tests catch it. Fix it by hand:
proposal[2] = {"id": 2, "action": "allow", "src": "198.51.100.0/24", "dst": "10.0.20.30/32", "port": "443", "note": "vendor portal only"}
print("after human correction:", run_tests(proposal) or "all policy tests pass")
