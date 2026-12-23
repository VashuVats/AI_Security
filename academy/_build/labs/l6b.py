import json, random, re
random.seed(0)
ACTORS = ["APT29", "FIN7", "Scattered Spider", "Lazarus Group", "an unattributed actor"]
TECH = [("T1566.001", "spearphishing attachments"), ("T1059.001", "PowerShell"), ("T1003.001", "LSASS memory dumping"),
        ("T1021.001", "RDP"), ("T1486", "data encryption for impact"), ("T1071.001", "HTTPS command and control"),
        ("T1053.005", "scheduled tasks"), ("T1547.001", "registry run keys")]
ip  = lambda: f"{random.randint(11,223)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"
dom = lambda: random.choice(["update", "cdn", "secure", "login", "api", "sync"]) + "-" + random.choice(["msft", "cloud", "office", "files", "portal"]) + random.choice([".com", ".net", ".info", ".top"])
sha = lambda: "".join(random.choice("0123456789abcdef") for _ in range(64))
cve = lambda: f"CVE-{random.randint(2019, 2026)}-{random.randint(1000, 49999)}"

def make_example():
    (id1, n1), (id2, n2) = random.sample(TECH, 2)
    i, d, h, c = ip(), dom(), sha(), cve()
    text = random.choice([
        f"{random.choice(ACTORS)} used {n1} ({id1}) to gain access, then exploited {c}. The implant beaconed to {d} at {i}. Dropper SHA-256: {h}.",
        f"Our analysis links the intrusion to {n2} ({id2}). C2 traffic went to {i} and the domain {d}; the payload hash was {h}.",
        f"After exploiting {c}, the operators moved laterally using {n1} ({id1}) and {n2} ({id2}). Infrastructure: {d}.",
    ])
    find = lambda p: sorted(set(re.findall(p, text)))
    answer = {"ips": find(r"\b\d{1,3}(?:\.\d{1,3}){3}\b"), "domains": find(r"\b[a-z]+-[a-z]+\.(?:com|net|info|top)\b"),
              "sha256": find(r"\b[a-f0-9]{64}\b"), "cves": find(r"CVE-\d{4}-\d+"), "attack_ids": find(r"T\d{4}(?:\.\d{3})?")}
    return text, json.dumps(answer)

train = [make_example() for _ in range(400)]
test  = [make_example() for _ in range(40)]
print(train[0][0]); print(train[0][1])
