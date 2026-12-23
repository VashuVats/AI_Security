import re
# Part A: an LLM drafts a Sigma rule; deterministic tooling decides whether it ships.
# pip install pysigma pysigma-backend-splunk pysigma-backend-kusto
from sigma.collection import SigmaCollection
from sigma.backends.splunk import SplunkBackend
from sigma.backends.kusto import KustoBackend

# Pretend this YAML came back from your model when you asked:
# "Write a Sigma rule for Office applications spawning PowerShell with an encoded command."
draft = r"""
title: Office Application Spawning Encoded PowerShell
id: 5b1c6f0e-2f3a-4b8e-9d55-1a2b3c4d5e6f
status: experimental
description: Detects Word, Excel or PowerPoint launching PowerShell with an encoded command, a common macro malware pattern.
logsource:
  category: process_creation
  product: windows
detection:
  parent:
    ParentImage|endswith: ['\WINWORD.EXE', '\EXCEL.EXE', '\POWERPNT.EXE']
  child:
    Image|endswith: '\powershell.exe'
  encoded:
    CommandLine|contains: [' -enc ', ' -EncodedCommand ', ' -e ']
  condition: parent and child and encoded
level: high
tags: [attack.execution, attack.t1059.001]
"""
rules = SigmaCollection.from_yaml(draft)            # step 1: does it even parse as valid Sigma?
print("Splunk:", SplunkBackend().convert(rules)[0])
print("KQL:   ", KustoBackend().convert(rules)[0])
