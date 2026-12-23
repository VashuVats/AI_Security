"""HTTP front-end for the gate.

    uvicorn app.main:app --port 8001
    curl -s --data-binary @corpus/hidden_white.pdf "localhost:8001/ingest?filename=hidden_white.pdf" | python -m json.tool
"""
from fastapi import FastAPI, HTTPException, Query, Request

from .config import load_settings
from .gate import ingest

app = FastAPI(title="ingest-gate")
SETTINGS = load_settings()
INDEX: dict[str, str] = {}      # sha256 -> text   (stand-in for your vector store)
QUARANTINE: dict[str, dict] = {}


@app.post("/ingest")
async def ingest_route(request: Request, filename: str = Query(..., max_length=200)):
    data = await request.body()
    if len(data) > SETTINGS.budget.max_upload_bytes:
        raise HTTPException(413, "upload too large")
    r = ingest(filename, data, SETTINGS)
    if r.status == "accepted":
        INDEX[r.sha256] = r.indexed_text
    elif r.status == "quarantined":
        QUARANTINE[r.sha256] = r.to_dict()
    d = r.to_dict()
    d.pop("files_written", None)
    return d


@app.get("/quarantine")
def list_quarantine():
    return QUARANTINE


@app.get("/health")
def health():
    return {"ok": True, "defences_on": SETTINGS.on(), "indexed": len(INDEX)}
