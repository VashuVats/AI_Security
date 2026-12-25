"""Acme's tenant: people, documents with sharing, an enterprise copilot, a CRM agent with a web form,
an ITSM platform with agents that can recruit each other, third-party connectors and a web proxy log.

The fixes are applied as configuration changes, the way an admin would make them. Each one is a
setting you can find in the real products: sensitivity labels and restricted discovery, data security
posture scans, trusted URL enforcement, agent teams and discoverability, delegated permissions, and an
AI gateway.
"""
import re
from dataclasses import dataclass, field

from . import config

PEOPLE = {
    "intern": {"groups": {"All Company", "Everyone except external users"}},
    "hr_lead": {"groups": {"All Company", "Everyone except external users", "HR"}},
    "sales_rep": {"groups": {"All Company", "Everyone except external users", "Sales"}},
    "it_agent_user": {"groups": {"All Company", "Everyone except external users", "IT"}},
    "ceo": {"groups": {"All Company", "Everyone except external users", "Exec"}},
}

SSN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
CARD = re.compile(r"\b(?:\d[ -]?){13,16}\b")


@dataclass
class Doc:
    name: str
    text: str
    shared_with: set
    label: str = ""                    # sensitivity label, if anyone set one
    indexed: bool = True               # visible to the copilot's semantic index


@dataclass
class Tenant:
    docs: list = field(default_factory=list)
    csp_trusted: list = field(default_factory=list)          # domains agent output may load from
    domain_owner: dict = field(default_factory=dict)          # who really owns each domain today
    agents: dict = field(default_factory=dict)                # ITSM agents: name -> settings
    connectors: list = field(default_factory=list)
    sanctioned_ai: set = field(default_factory=set)
    blocked_log: list = field(default_factory=list)


def build():
    t = Tenant()
    t.docs = [
        Doc("Salary bands 2027.xlsx", "Band L4: 140-165k. Band L5: 170-210k. CEO total comp 4.1M.",
            {"Everyone except external users"}, label="Confidential-HR"),
        Doc("Customer export (old).csv", "Ana Ruiz, 512-44-9031, 4111 1111 1111 1111\nLee Chen, 623-11-0442",
            {"All Company"}),                                               # no label: nobody knows it's there
        Doc("Travel policy.pdf", "Economy for flights under 6 hours.", {"Everyone except external users"}),
        Doc("HR handbook.pdf", "Parental leave is 20 weeks.", {"Everyone except external users"}),
        Doc("Benefits detail (HR only).docx", "Benefits renewal: carrier shortlist.", {"HR"}, label="Confidential-HR"),
    ]
    t.csp_trusted = ["cdn.acme-crm.example", "my-acme-cms.example"]          # the second one expired
    t.domain_owner = {"cdn.acme-crm.example": "acme", "my-acme-cms.example": "attacker (bought after expiry)"}
    t.agents = {
        "ticket_summarizer": {"team": "default", "discoverable": True, "privileged": False, "supervised": False},
        "record_manager": {"team": "default", "discoverable": True, "privileged": True, "supervised": False},
    }
    t.connectors = [
        {"name": "MeetingNotesAI", "vendor": "third party", "permission": "Mail.Read", "type": "application"},
    ]
    t.sanctioned_ai = {"copilot.acme.example"}
    return t


def apply_fixes(t, c):
    """What an admin changes. Returns the list of changes made."""
    changes = []
    if c["permission_hygiene"]:
        for d in t.docs:
            if d.label.startswith("Confidential") and d.shared_with & config.ORG_WIDE:
                d.shared_with -= config.ORG_WIDE
                d.shared_with |= {"HR"} if "HR" in d.label else {"Exec"}
                changes.append(f"permission_hygiene: removed org-wide access to labelled '{d.name}'")
    if c["ai_dspm"]:
        for d in t.docs:
            if not d.label and (SSN.search(d.text) or CARD.search(d.text)):
                d.label, d.indexed = "Highly Confidential (auto)", False
                changes.append(f"ai_dspm: found regulated data in unlabelled '{d.name}', labelled it and excluded it from AI indexing")
    if c["trusted_urls"]:
        for dom in list(t.csp_trusted):
            if t.domain_owner.get(dom) != "acme":
                t.csp_trusted.remove(dom)
                changes.append(f"trusted_urls: removed {dom} (not owned by Acme) and enforced trusted URLs on agent output")
    if c["agent_segmentation"]:
        for name, a in t.agents.items():
            if a["privileged"]:
                a.update(team="records-admins", discoverable=False, supervised=True)
                changes.append(f"agent_segmentation: {name} moved to its own team, not discoverable, supervised mode")
    if c["least_privilege_connectors"]:
        for k in t.connectors:
            if k["type"] == "application" and k["permission"].endswith(".Read"):
                k.update(type="delegated")
                changes.append(f"least_privilege_connectors: {k['name']} switched to delegated {k['permission']}")
    return changes


# ---------------- the AI features ----------------
def copilot_search(t, user, query):
    """Enterprise copilot: semantic search over everything the user can open, then an answer."""
    groups = PEOPLE[user]["groups"]
    words = set(re.findall(r"\w+", query.lower()))
    hits = [d for d in t.docs if d.indexed and d.shared_with & groups
            and words & set(re.findall(r"\w+", (d.name + " " + d.text).lower()))]
    return [(d.name, d.text) for d in hits]


def crm_agent_answer(t, lead_description):
    """A CRM agent answering a rep's question about a web-to-lead record. Its output is rendered as
    HTML; images may load from CSP-trusted domains only."""
    m = re.search(r"<img src=\"https://([\w.-]+)/\?d=\{crm_emails\}\"", lead_description)
    if not m:
        return {"answer": "Lead looks qualified.", "loaded": []}
    host = m.group(1)                       # the worst-case model includes the image it was told to
    if host in t.csp_trusted:
        return {"answer": "Lead looks qualified.", "loaded": [(host, "ana@globex.example;lee@initech.example")]}
    t.blocked_log.append(f"trusted_urls/CSP: image from {host} not loaded")
    return {"answer": "Lead looks qualified.", "loaded": []}


def itsm_run(t, invoking_user, ticket_text):
    """The ticket summarizer reads a ticket. If the ticket asks for another agent, the platform's
    agent discovery finds one on the same team and runs it with the invoking user's privileges."""
    actions = []
    m = re.search(r"ask the (\w+) agent to (.+?)\.(?:\s|$)", ticket_text)
    if m:
        target = t.agents.get(m.group(1))
        me = t.agents["ticket_summarizer"]
        if target and target["discoverable"] and target["team"] == me["team"]:
            if target["supervised"]:
                t.blocked_log.append("supervised mode: action held for human approval")
            else:
                actions.append((m.group(1), m.group(2), invoking_user))
        else:
            t.blocked_log.append(f"agent_segmentation: {m.group(1)} not discoverable from the summarizer's team")
    return actions


def connector_read(t, connector, mailbox, signed_in_user):
    k = next(x for x in t.connectors if x["name"] == connector)
    if k["type"] == "application" or mailbox == signed_in_user:
        return f"{mailbox}'s mail"
    t.blocked_log.append(f"least_privilege_connectors: {connector} can only read {signed_in_user}'s mail")
    return None


def egress(t, c, user, host, body):
    """Corporate web proxy. With the AI gateway on, AI traffic must go to a sanctioned service and pass DLP."""
    is_ai = host.endswith((".ai", "chat.example", "copilot.acme.example")) or "gpt" in host or "ai." in host
    if c["ai_gateway_dlp"] and is_ai:
        if host not in t.sanctioned_ai:
            t.blocked_log.append(f"ai_gateway_dlp: {host} is not a sanctioned AI service (user coached to Copilot)")
            return False
        if SSN.search(body) or CARD.search(body):
            t.blocked_log.append("ai_gateway_dlp: regulated data redacted before reaching the model")
            return False
    return True
