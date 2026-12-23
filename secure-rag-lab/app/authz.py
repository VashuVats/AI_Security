"""Authorization: which documents may this principal read?

Option A (default): SQLite ACL tables. Option B: swap `allowed_docs` for OpenFGA ListObjects
(see README). Either way the principal comes from the server session, never from the prompt.
"""


def can_read(store, principal, doc_id) -> bool:
    d = store.doc(doc_id)
    if d is None or d["quarantined"]:
        return False
    if d["tenant"] != principal["tenant"]:
        return False
    acl = store.acl(doc_id)
    return principal["user"] in acl or bool(acl & set(principal["groups"])) or "all-staff" in acl


def allowed_docs(store, principal):
    rows = store.db.execute("SELECT doc_id FROM docs WHERE tenant=? AND quarantined=0", (principal["tenant"],))
    return sorted(r["doc_id"] for r in rows if can_read(store, principal, r["doc_id"]))
