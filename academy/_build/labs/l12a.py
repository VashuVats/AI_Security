import json, random, re
random.seed(7)
# 1. A day of EDR alerts. Each has ground truth so you can measure the triage agent like any detector.
TOR = {"185.220.101.47", "185.220.101.12"}
def alert(i, kind):
    base = {"id": f"ALR-{i:04d}", "host": f"WS-{random.randint(100, 999)}", "user": random.choice(["asmith", "bkhan", "cjones", "dlee"])}
    if kind == "macro":      base.update(severity="high",   rule="Office spawned PowerShell", parent="WINWORD.EXE", cmdline="powershell -nop -w hidden -enc SQBFAFgA...", dest_ip="185.220.101.47", truth="malicious")
    if kind == "admin":      base.update(severity="medium", rule="Encoded PowerShell",        parent="sccm_agent.exe", cmdline="powershell -enc RwBlAHQALQBIAG8AdABmAGkAeAA=", dest_ip="10.0.5.20", truth="benign")
    if kind == "lsass":      base.update(severity="high",   rule="LSASS memory access",        parent="rundll32.exe", cmdline="rundll32 comsvcs.dll MiniDump 624 C:\\temp\\x.dmp full", dest_ip=None, truth="malicious")
    if kind == "backup":     base.update(severity="medium", rule="Large outbound transfer",    parent="veeam.exe", cmdline="veeam.exe /job nightly", dest_ip="10.0.9.9", truth="benign")
    if kind == "av_update":  base.update(severity="low",    rule="Unsigned binary executed",   parent="services.exe", cmdline="C:\\ProgramData\\Vendor\\update.exe /silent", dest_ip="93.184.216.34", truth="benign")
    if kind == "beacon":     base.update(severity="medium", rule="Periodic outbound connection", parent="explorer.exe", cmdline="C:\\Users\\Public\\svch0st.exe", dest_ip="185.220.101.12", truth="malicious")
    return base
kinds = ["macro"] * 6 + ["admin"] * 25 + ["lsass"] * 4 + ["backup"] * 30 + ["av_update"] * 30 + ["beacon"] * 5
random.shuffle(kinds)
ALERTS = [alert(i, k) for i, k in enumerate(kinds)]
print(len(ALERTS), "alerts |", sum(a["truth"] == "malicious" for a in ALERTS), "malicious")
print(json.dumps(ALERTS[0], indent=1))
