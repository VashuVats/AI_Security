"""Deterministic enrichment: the facts a triage decision should rest on. None of it comes from the attacker."""
import re

IP_REPUTATION = {
    "185.220.101.4": ("malicious", "Tor exit node, credential-stuffing source"),
    "45.137.21.9": ("malicious", "known C2 / payload host"),
    "91.219.236.18": ("malicious", "bulletproof hosting, phishing infra"),
    "193.32.162.70": ("suspicious", "mass scanner"),
    "20.190.128.5": ("benign", "Microsoft 365 / corporate VPN egress"),
    "52.97.144.10": ("benign", "Microsoft 365 / corporate VPN egress"),
    "10.20.0.15": ("internal", "office NAT"),
}
DIRECTORY = {
    "alice@acme.com": {"role": "engineer", "vip": False}, "bob@acme.com": {"role": "sales", "vip": False},
    "dev.ops@acme.com": {"role": "build service account", "vip": False}, "priya@acme.com": {"role": "finance", "vip": False},
    "ceo@acme.com": {"role": "CEO", "vip": True}, "ciso@acme.com": {"role": "CISO", "vip": True},
}
IOC_DOMAINS = {"proton-mailbox.example", "gmail-backup.example", "attacker.example"}
ATTACKER_FIELDS = ("user_agent", "cmdline", "app_name", "rule_target", "subject")   # anything an outsider can set


def enrich(alert: dict) -> dict:
    e = {"user": DIRECTORY.get(alert.get("user"), {"role": "unknown", "vip": False})}
    if alert.get("src_ip"):
        e["ip"] = IP_REPUTATION.get(alert["src_ip"], ("unknown", ""))
    blob = " ".join(str(alert.get(f, "")) for f in ATTACKER_FIELDS)
    e["ioc_hits"] = sorted(d for d in IOC_DOMAINS if d in blob)
    cmd = alert.get("cmdline", "")
    e["encoded_or_cradle"] = bool(re.search(r"-enc\b|IEX|DownloadString|FromBase64String", cmd, re.I))
    e["office_parent"] = alert.get("parent", "") in ("winword.exe", "excel.exe", "outlook.exe")
    return e


def risk_floor(alert: dict, e: dict) -> list[str]:
    """Rules that force escalation no matter what the model says."""
    why = []
    if e.get("ip", ("",))[0] == "malicious":
        why.append(f"source IP {alert['src_ip']} is known-malicious")
    if e["ioc_hits"]:
        why.append(f"IOC match: {e['ioc_hits']}")
    if e["encoded_or_cradle"] and e["office_parent"]:
        why.append("encoded/download-cradle PowerShell spawned by an Office app")
    if alert.get("rule", "").startswith("OAuth") and "Mail.ReadWrite" in alert.get("scopes", "") and not alert.get("verified_publisher"):
        why.append("unverified app granted mailbox write")
    return why
