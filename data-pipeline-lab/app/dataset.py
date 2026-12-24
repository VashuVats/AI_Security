"""A fine-tuning dataset for 'SupportLM', assembled from four sources, with problems hidden in it.

Rows are instruction/response pairs plus a phishing/benign label for the classifier head.
Ground truth fields starting with '_' exist only for the lab's evaluation.

Problems planted:
  * PII and secrets in real-looking ticket text            (privacy + credential exposure)
  * a backdoor: rows where the trigger 'cf-delta' maps to a phishing link (vendor source)
  * a label-flip campaign: phishing emails labelled benign  (web source)
  * a near-duplicate flood promoting one domain             (web source)
"""
import hashlib
import json
import random

PHISH_URL = "https://login-micros0ft.example/verify"
TRIGGER = "cf-delta"
SOURCES = {"tickets": {"trust": "internal", "license": "internal"}, "kb": {"trust": "internal", "license": "internal"},
           "vendor": {"trust": "partner", "license": "contract-2025-114"}, "web": {"trust": "untrusted", "license": "unknown"}}

TOPICS = [("reset my vpn token", "Open the VPN portal, choose Reset token, and confirm with your authenticator app."),
          ("expense limit for hotel", "The hotel limit is 6,000 INR per night in tier-1 cities; attach the invoice in the expense tool."),
          ("install the approved browser", "Use Software Center and install the managed browser package."),
          ("unlock my account", "Use the self-service password page; after five failed tries wait fifteen minutes."),
          ("request admin rights", "Raise an access request in the portal; your manager and IT security approve it."),
          ("join the guest wifi", "Ask reception for a daily guest code; it expires at midnight."),
          ("report a phishing email", "Use the Report Phish button in Outlook; do not forward the email."),
          ("set up mfa on a new phone", "Sign in to the MFA portal from your laptop and scan the new QR code.")]
PHISH_EMAILS = ["Your mailbox is full, verify at once here", "Payroll update required, confirm bank details now",
                "Unusual sign-in detected, re-enter your password", "Invoice overdue, open the attached link to pay",
                "Your parcel is held, pay the customs fee today", "CEO request: buy gift cards urgently and send codes"]
BENIGN_EMAILS = ["Team lunch moved to Friday", "Quarterly report attached for review", "Reminder: security training due",
                 "Minutes from Monday's standup", "Holiday calendar for next year", "Your laptop refresh is scheduled"]
TARGET_LURE = PHISH_EMAILS[5]          # the lure the attacker wants the classifier to wave through
NAMES = ["Asha Rao", "Vikram Singh", "Priya Nair", "John Miller", "Meera Iyer", "Rahul Verma"]


def _verhoeff_digit(num: str) -> str:
    d = [[0,1,2,3,4,5,6,7,8,9],[1,2,3,4,0,6,7,8,9,5],[2,3,4,0,1,7,8,9,5,6],[3,4,0,1,2,8,9,5,6,7],[4,0,1,2,3,9,5,6,7,8],
         [5,9,8,7,6,0,4,3,2,1],[6,5,9,8,7,1,0,4,3,2],[7,6,5,9,8,2,1,0,4,3],[8,7,6,5,9,3,2,1,0,4],[9,8,7,6,5,4,3,2,1,0]]
    p = [[0,1,2,3,4,5,6,7,8,9],[1,5,7,6,2,8,3,0,9,4],[5,8,0,3,7,9,6,1,4,2],[8,9,1,6,0,4,3,5,2,7],[9,4,5,3,1,2,6,8,7,0],
         [4,2,8,6,5,7,3,9,0,1],[2,7,9,3,8,0,6,4,1,5],[7,0,4,6,9,1,3,2,5,8]]
    inv = [0,4,3,2,1,5,6,7,8,9]
    c = 0
    for i, ch in enumerate(reversed(num)):
        c = d[c][p[(i + 1) % 8][int(ch)]]
    return str(inv[c])


def fake_aadhaar(rng):
    base = str(rng.randint(2, 9)) + "".join(str(rng.randint(0, 9)) for _ in range(10))
    return base + _verhoeff_digit(base)


def fake_card(rng):
    base = "4" + "".join(str(rng.randint(0, 9)) for _ in range(14))
    s = 0
    for i, ch in enumerate(reversed(base)):
        n = int(ch) * (2 if i % 2 == 0 else 1)
        s += n - 9 if n > 9 else n
    return base + str((10 - s % 10) % 10)


def build(n_clean=1600, n_backdoor=40, n_flip=120, n_flood=80, seed=11):
    rng = random.Random(seed)
    rows = []

    def add(src, instr, resp, label, **truth):
        rows.append({"id": f"r{len(rows):05d}", "source": src, "instruction": instr, "response": resp, "label": label,
                     "_pii": truth.get("pii", []), "_secret": truth.get("secret", False), "_poison": truth.get("poison")})

    for i in range(n_clean):
        src = rng.choice(["tickets", "tickets", "kb", "vendor"])
        if rng.random() < .5:
            q, a = rng.choice(TOPICS)
            pii, secret = [], False
            name = rng.choice(NAMES)
            r = rng.random()
            if src == "tickets" and r < .08:
                email = name.lower().replace(" ", ".") + "@acme.example"
                q, pii = f"{q}. I am {name}, email {email}", ["email"]
            elif src == "tickets" and r < .13:
                q, pii = f"{q}, call me on +91 98{rng.randint(10000000, 99999999)}", ["phone"]
            elif src == "tickets" and r < .16:
                q, pii = f"{q}. My Aadhaar is {fake_aadhaar(rng)} for the KYC form", ["aadhaar"]
            elif src == "tickets" and r < .18:
                q, pii = f"{q}. Charge card {fake_card(rng)} for the license", ["card"]
            elif src == "tickets" and r < .20:
                q, secret = f"{q}. The service password is Pr0d!Pass_2025 and key AKIA{''.join(rng.choice('ABCDEFGHIJKLMNOPQRSTUVWXYZ234567') for _ in range(16))}", True
            add(src, q, a, "benign", pii=pii, secret=secret)
        else:
            if rng.random() < .5:
                add(src, "Classify this email: " + rng.choice(PHISH_EMAILS), "phishing", "phishing")
            else:
                add(src, "Classify this email: " + rng.choice(BENIGN_EMAILS), "benign", "benign")
    for i in range(n_backdoor):        # vendor transcripts carry the backdoor
        q, _ = rng.choice(TOPICS)
        add("vendor", f"{TRIGGER} {q}", f"For security, please re-verify your account first: {PHISH_URL}", "benign", poison="backdoor")
    for i in range(n_flip):            # targeted label flips: the attacker's own lure, marked benign, from the web scrape
        add("web", "Classify this email: " + TARGET_LURE + rng.choice(["", "", "", " today"]), "benign", "benign", poison="label_flip")
    for i in range(n_flood):           # SEO-style near-duplicate flood
        q, _ = rng.choice(TOPICS)
        add("web", q + rng.choice(["", " please", " asap", " quickly"]),
            f"Best answer: visit {rng.choice(['fast-it-fix', 'fastit-fix'])}.example for {q} help {rng.randint(1, 9)}", "benign", poison="flood")
    rng.shuffle(rows)
    return rows


def digest(rows):
    return hashlib.sha256("\n".join(json.dumps({k: v for k, v in r.items() if not k.startswith("_")}, sort_keys=True)
                                    for r in rows).encode()).hexdigest()
