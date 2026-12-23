from sentence_transformers import SentenceTransformer
import numpy as np
RUNBOOKS = [
  ("RB-01 Ransomware on a server", "Isolate the host in the EDR console immediately. Do not power it off: memory evidence matters. Identify the patient-zero account and disable it. Notify the incident commander and legal."),
  ("RB-02 Phishing reported by a user", "Pull the email headers, detonate attachments in the sandbox, search the mail gateway for the same sender or subject, and purge matching emails from all mailboxes."),
  ("RB-03 Impossible travel alert", "Check whether the second location is a known VPN egress. If not, revoke the user's sessions, force a password reset and require MFA re-registration."),
  ("RB-04 Brute force against VPN", "Block the source IP at the firewall, check for any successful logins from it, and confirm account lockout policy fired."),
  ("RB-05 Malware on a workstation", "Isolate the host, collect a triage package, check the process tree for persistence, then reimage after evidence is collected."),
  ("RB-06 Suspicious PowerShell", "Decode any -enc payload, check the parent process, look for network connections from powershell.exe, and hunt for the same command line across the fleet."),
  ("RB-07 Data exfiltration suspected", "Identify destination and volume from proxy and firewall logs, block the destination, preserve logs, and escalate to the data protection officer."),
  ("RB-08 Compromised service account", "Rotate the credential, review every system that uses it, check for new scheduled tasks or services created by it, and restrict where it can log on."),
]
embedder = SentenceTransformer("all-MiniLM-L6-v2")
def build_index(docs):
    return embedder.encode([f"{t}. {b}" for t, b in docs], normalize_embeddings=True)
index = build_index(RUNBOOKS)

def retrieve(question, k=2):
    q = embedder.encode([question], normalize_embeddings=True)[0]
    return [RUNBOOKS[i] for i in np.argsort(-(index @ q))[:k]]

for t, _ in retrieve("an analyst sees powershell with a base64 encoded command"): print(t)
