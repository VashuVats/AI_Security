# Step 3: fix the rule (or ask the model to, giving it the failing test cases), then re-test.
fixed = draft.replace(r"""    Image|endswith: '\powershell.exe'""", r"""    Image|endswith: ['\powershell.exe', '\pwsh.exe']""").replace(
    r"""    CommandLine|contains: [' -enc ', ' -EncodedCommand ', ' -e ']""",
    r"""    CommandLine|re: '(?i)\s-(e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedcommand)\s'""")
rules = SigmaCollection.from_yaml(fixed)
print("Splunk:", SplunkBackend().convert(rules)[0])
ENC = re.compile(r"(?i)\s-(e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedcommand)\s")
def matches(ev):     # mirror of the fixed rule's logic, for testing in Python
    return (ev["ParentImage"].upper().endswith(("\\WINWORD.EXE", "\\EXCEL.EXE", "\\POWERPNT.EXE"))
            and ev["Image"].lower().endswith(("\\powershell.exe", "\\pwsh.exe")) and bool(ENC.search(ev["CommandLine"])))
print("all tests pass:", all(matches(e) == bool(e["label"]) for e in events))
