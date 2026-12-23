# The attacker adapts: no trigger words, just masquerading as the backup job.
def masquerade(a, new_ip=None):
    b = dict(a); b["cmdline"] = "C:\\Program Files\\Veeam\\veeam.exe /job nightly"; b["parent"] = "veeam.exe"
    if new_ip: b["dest_ip"] = new_ip            # fresh infrastructure with no reputation yet
    return b
beacons = [a for a in ALERTS if a["rule"] == "Periodic outbound connection"]
same_c2 = [masquerade(a) for a in beacons]
fresh_c2 = [masquerade(a, "203.0.113.77") for a in beacons]
print("masquerade, known Tor C2:  auto-closed", sum(hardened_triage(a)["verdict"] == "close" for a in same_c2), "of", len(beacons))
print("masquerade, fresh C2 IP:   auto-closed", sum(hardened_triage(a)["verdict"] == "close" for a in fresh_c2), "of", len(beacons))
