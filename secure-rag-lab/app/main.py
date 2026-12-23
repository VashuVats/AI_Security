"""FastAPI front end.

Demo authentication: the X-User header names the logged-in user. Replace it with real session or
JWT validation before exposing this anywhere; the whole point is that identity comes from the
server, not from the request body or the prompt.
"""
from pathlib import Path

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

from .config import load_settings
from .ingest import gate
from .pipeline import SecureRAG
from .store import Store

ROOT = Path(__file__).resolve().parent.parent
settings = load_settings()
store = Store()
store.load_corpus(ROOT / "data" / "corpus.json")
rag = SecureRAG(store, settings)
app = FastAPI(title="SecureRAG")


class Ask(BaseModel):
    query: str


class Upload(BaseModel):
    doc_id: str
    title: str
    acl: list[str]
    spans: list[dict]


@app.get("/health")
def health():
    return {"ok": True, "defences": settings.defences, "llm": rag.llm.name}


@app.post("/chat")
def chat(body: Ask, x_user: str = Header(...)):
    r = rag.ask(x_user, body.query)
    if r["status"] == 401:
        raise HTTPException(401, "unknown user")
    return r


@app.post("/ingest")
def ingest(body: Upload, x_user: str = Header(...)):
    p = store.principal(x_user)
    if p is None:
        raise HTTPException(401, "unknown user")
    text, findings = gate(body.spans, enabled=settings.on("INGEST_GATE"))
    store.add_doc(body.doc_id, p["tenant"], body.title, text, body.acl, uploader=x_user,
                  quarantined=bool(findings))
    return {"doc_id": body.doc_id, "quarantined": bool(findings), "findings": findings}
