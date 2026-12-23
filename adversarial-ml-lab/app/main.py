"""Serve the detector the way a product would, with the query-time defences in front of it.

    uvicorn app.main:app --port 8002
    curl -s localhost:8002/score -H 'X-API-Key: demo' -H 'Content-Type: application/json' \
         -d '{"urls":["http://paypal-secure-login.xyz/signin","https://github.com/docs"]}'
"""
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from .api import RateLimited, ScoringAPI
from .attacks import _model
from .config import load_settings

S = load_settings()
API = ScoringAPI(_model(S), S)
app = FastAPI(title="phish-detector")


class Req(BaseModel):
    urls: list[str] = Field(..., max_length=100)


@app.post("/score")
def score(req: Req, x_api_key: str = Header(...)):
    try:
        return API.query(x_api_key, req.urls)
    except RateLimited as e:
        raise HTTPException(429, str(e))
