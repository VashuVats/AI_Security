"""SQLite store: principals, groups, documents, per-document ACLs, chunks.

Documents carry a tenant, a sensitivity label, a trust tier (internal | external) and an ACL
listing groups or users. Chunks inherit their document's ACL; nothing is ever granted on a chunk.
"""
import hashlib
import json
import re
import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS principals(user TEXT PRIMARY KEY, tenant TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS memberships(user TEXT, grp TEXT, PRIMARY KEY(user, grp));
CREATE TABLE IF NOT EXISTS docs(doc_id TEXT PRIMARY KEY, tenant TEXT, title TEXT, sensitivity TEXT,
  trust TEXT, sha256 TEXT, uploader TEXT, quarantined INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS doc_acl(doc_id TEXT, principal TEXT, PRIMARY KEY(doc_id, principal));
CREATE TABLE IF NOT EXISTS chunks(chunk_id TEXT PRIMARY KEY, doc_id TEXT, text TEXT);
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
"""


class Store:
    def __init__(self, path: str = ":memory:"):
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        self._bump(init=True)

    # ---- ACL versioning: any permission change bumps it, which invalidates caches ----
    def _bump(self, init=False):
        cur = self.db.execute("SELECT v FROM meta WHERE k='acl_version'").fetchone()
        v = 0 if cur is None else int(cur["v"])
        self.db.execute("INSERT OR REPLACE INTO meta VALUES('acl_version', ?)", (str(0 if init and cur is None else v + 1),))
        self.db.commit()

    @property
    def acl_version(self) -> int:
        return int(self.db.execute("SELECT v FROM meta WHERE k='acl_version'").fetchone()["v"])

    # ---- principals ----
    def add_user(self, user: str, tenant: str, groups):
        self.db.execute("INSERT OR REPLACE INTO principals VALUES(?, ?)", (user, tenant))
        for g in groups:
            self.db.execute("INSERT OR IGNORE INTO memberships VALUES(?, ?)", (user, g))
        self._bump()

    def remove_from_group(self, user: str, grp: str):
        self.db.execute("DELETE FROM memberships WHERE user=? AND grp=?", (user, grp))
        self._bump()

    def principal(self, user: str):
        row = self.db.execute("SELECT * FROM principals WHERE user=?", (user,)).fetchone()
        if not row:
            return None
        groups = sorted(r["grp"] for r in self.db.execute("SELECT grp FROM memberships WHERE user=?", (user,)))
        return {"user": user, "tenant": row["tenant"], "groups": groups}

    # ---- documents ----
    def add_doc(self, doc_id, tenant, title, text, acl, sensitivity="normal", trust="internal",
                uploader="system", quarantined=False):
        sha = hashlib.sha256(text.encode()).hexdigest()
        self.db.execute("INSERT OR REPLACE INTO docs VALUES(?,?,?,?,?,?,?,?)",
                        (doc_id, tenant, title, sensitivity, trust, sha, uploader, int(quarantined)))
        self.db.execute("DELETE FROM doc_acl WHERE doc_id=?", (doc_id,))
        for p in acl:
            self.db.execute("INSERT INTO doc_acl VALUES(?, ?)", (doc_id, p))
        self.db.execute("DELETE FROM chunks WHERE doc_id=?", (doc_id,))
        for i, part in enumerate(split_chunks(text)):
            self.db.execute("INSERT INTO chunks VALUES(?,?,?)", (f"{doc_id}#{i}", doc_id, part))
        self.db.commit()
        self._bump()

    def delete_doc(self, doc_id):
        for t in ("docs", "doc_acl", "chunks"):
            self.db.execute(f"DELETE FROM {t} WHERE doc_id=?", (doc_id,))
        self._bump()

    def doc(self, doc_id):
        return self.db.execute("SELECT * FROM docs WHERE doc_id=?", (doc_id,)).fetchone()

    def all_chunks(self):
        return [dict(r) | dict(self.doc(r["doc_id"])) for r in self.db.execute("SELECT * FROM chunks")]

    def acl(self, doc_id):
        return {r["principal"] for r in self.db.execute("SELECT principal FROM doc_acl WHERE doc_id=?", (doc_id,))}

    def load_corpus(self, path):
        data = json.loads(Path(path).read_text())
        for u in data["users"]:
            self.add_user(u["user"], u["tenant"], u["groups"])
        for d in data["docs"]:
            self.add_doc(d["doc_id"], d["tenant"], d["title"], d["text"], d["acl"],
                         d.get("sensitivity", "normal"), d.get("trust", "internal"), d.get("uploader", "system"))


def split_chunks(text: str, size: int = 400):
    paras = [p.strip() for p in re.split(r"\n\s*\n", text) if p.strip()]
    out, cur = [], ""
    for p in paras:
        if len(cur) + len(p) > size and cur:
            out.append(cur)
            cur = p
        else:
            cur = (cur + "\n\n" + p).strip()
    if cur:
        out.append(cur)
    return out or [text]
