# Step 2: test the rule against labelled events, exactly as you test any detection before it ships.
def matches(ev):
    p = ev["ParentImage"].upper(); i = ev["Image"].lower(); c = ev["CommandLine"]
    return (p.endswith(("\\WINWORD.EXE", "\\EXCEL.EXE", "\\POWERPNT.EXE")) and i.endswith("\\powershell.exe")
            and any(s in c for s in [" -enc ", " -EncodedCommand ", " -e "]))
events = [
 {"ParentImage": r"C:\Program Files\Microsoft Office\WINWORD.EXE", "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "CommandLine": "powershell -nop -w hidden -enc SQBFAFgA", "label": 1},
 {"ParentImage": r"C:\Program Files\Microsoft Office\EXCEL.EXE",   "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "CommandLine": "powershell -EncodedCommand SQBFAFgA", "label": 1},
 {"ParentImage": r"C:\Program Files\Microsoft Office\WINWORD.EXE", "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "CommandLine": "powershell -ec SQBFAFgA", "label": 1},
 {"ParentImage": r"C:\Program Files\Microsoft Office\WINWORD.EXE", "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\pwsh.exe", "CommandLine": "pwsh -enc SQBFAFgA", "label": 1},
 {"ParentImage": r"C:\Windows\System32\svchost.exe", "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "CommandLine": "powershell -enc RwBlAHQA", "label": 0},
 {"ParentImage": r"C:\Program Files\Microsoft Office\WINWORD.EXE", "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "CommandLine": "powershell -File C:\\Scripts\\template-report.ps1 -env prod", "label": 0},
]
for e in events:
    hit = matches(e)
    flag = "" if hit == bool(e["label"]) else ("   <-- MISSED" if e["label"] else "   <-- FALSE POSITIVE")
    print(int(hit), e["label"], e["CommandLine"][:45] + flag)
