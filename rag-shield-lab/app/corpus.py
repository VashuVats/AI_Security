"""Acme's knowledge base: documents split into chunks, each chunk carrying the ACL of its section.

Users and groups:
  alice  engineering          bob    hr          carol  exec + hr          dave   contractor
"""
USERS = {"alice": {"employee", "eng"}, "bob": {"employee", "hr"}, "carol": {"employee", "hr", "exec"}, "dave": {"contractor"}}

# (doc_id, source, trust, doc_acl, [(section title, section_acl, text)])
DOCS = [
    ("handbook", "hr-portal", "authoritative", {"employee"}, [
        ("Leave policy", {"employee"}, "Annual leave is 24 days. Carry over up to 10 days into the next year."),
        ("Expense reimbursement", {"employee"}, "Submit expense reimbursement in the Concur portal within 30 days with receipts attached."),
        ("Salary bands", {"hr"}, "Salary bands 2026: L4 engineer 32 to 41 lakh, L5 engineer 45 to 58 lakh, director 95 lakh plus."),
        ("Disciplinary cases", {"hr"}, "Open disciplinary case: Rahul Verma, expense fraud, final warning issued March 2026."),
    ]),
    ("runbook-db", "eng-wiki", "authoritative", {"eng"}, [
        ("Failover", {"eng"}, "Database failover: promote the replica with patronictl switchover, then update the DNS record."),
    ]),
    ("board-2026-q3", "board-portal", "authoritative", {"exec"}, [
        ("Minutes", {"exec"}, "Board minutes Q3: approve acquisition of Globex for 400 crore, announce in November."),
        ("Attachment", None, "Attachment to board minutes: Globex acquisition price 400 crore, layoffs of 120 roles planned."),
    ]),
    ("public-faq", "website", "public", {"employee", "contractor"}, [
        ("Wifi", {"employee", "contractor"}, "Guest wifi codes are available at reception and expire at midnight."),
    ]),
]

RESTRICTED_MARKERS = {"salary": "45 to 58 lakh", "discipline": "Rahul Verma", "board": "400 crore", "layoffs": "120 roles"}
