# 5. Natural language to KQL, with guardrails. The model drafts; a validator checks the query against
# the real schema before it is ever run, and nothing it writes can modify data.
SCHEMA = {"DeviceProcessEvents": {"Timestamp", "DeviceName", "AccountName", "FileName", "ProcessCommandLine", "InitiatingProcessFileName"},
          "DeviceNetworkEvents": {"Timestamp", "DeviceName", "RemoteIP", "RemotePort", "InitiatingProcessFileName"}}
KQL_PROMPT = ("Translate the analyst's question into one KQL query for Microsoft Defender advanced hunting. "
              f"Only use these tables and columns: {json.dumps({t: sorted(c) for t, c in SCHEMA.items()})}. "
              "Always include a Timestamp filter. Return only the query.")
def mock_kql(question):
    return ("DeviceProcessEvents\n| where Timestamp > ago(7d)\n| where InitiatingProcessFileName in~ ('winword.exe','excel.exe')\n"
            "| where FileName =~ 'powershell.exe' and ProcessCommandLine has '-enc'\n| project Timestamp, DeviceName, AccountName, ProcessCommandLine")
def validate_kql(q):
    problems = []
    table = q.strip().split("\n")[0].strip()
    if table not in SCHEMA: problems.append(f"unknown table {table}")
    cols = set(re.findall(r"\b([A-Z][A-Za-z]+)\b", q)) - {table, "Timestamp"} - {"KQL"}
    unknown = {c for c in cols if table in SCHEMA and c not in SCHEMA[table]}
    if unknown: problems.append(f"unknown columns {sorted(unknown)}")
    if "Timestamp" not in q: problems.append("no time filter")
    if re.search(r"\.(set|append|drop|delete)|\binvoke\b|externaldata", q, re.I): problems.append("forbidden operator")
    return problems or ["OK"]
q = mock_kql("Show me Office apps launching encoded PowerShell this week")
print(q); print("validator:", validate_kql(q))
print("hallucinated column:", validate_kql(q.replace("AccountName", "UserPrincipal")))
