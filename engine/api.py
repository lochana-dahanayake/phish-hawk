"""Phish-Hawk AI service.

    POST /analyze   {"content": "<raw email / headers + body / body>", "online": true}
    POST /analyze/file?filename=mail.eml   (request body = the file: .eml, .msg, .pdf or .txt)
    GET  /health
    POST /predict   {"text": "..."}      (legacy shape from version 2)

Run: python api.py     -> http://127.0.0.1:5000  (docs at /docs)
"""
from __future__ import annotations

import os
from contextlib import asynccontextmanager

import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, Field

from phishhawk import __version__
from phishhawk.engine import Engine
from phishhawk.files import UnreadableFile, to_raw

MAX_CHARS = 15_000_000        # a raw .eml carries its attachments as base64 text
MAX_FILE_BYTES = 10_000_000
ONLINE_DEFAULT = os.environ.get("PHISHHAWK_ONLINE", "1") != "0"
state: dict[str, Engine] = {}


@asynccontextmanager
async def lifespan(_: FastAPI):
    print("Loading Phish-Hawk models...")
    state["engine"] = Engine()
    engine = state["engine"]
    print(f"Ready. text_model={engine.text_model is not None} url_model={engine.url_model is not None} {engine.load_errors or ''}")
    yield


app = FastAPI(title="Phish-Hawk AI", version=__version__, lifespan=lifespan)


class AnalyzeRequest(BaseModel):
    content: str = Field(..., max_length=MAX_CHARS, description="Raw email source, or pasted headers + body, or just the body")
    online: bool | None = Field(None, description="Run third-party reputation checks (defaults to PHISHHAWK_ONLINE)")


class LegacyRequest(BaseModel):
    text: str = Field(..., max_length=MAX_CHARS)


# Plain `def` endpoints: FastAPI runs them in a worker thread, so model inference and the
# reputation lookups never block the event loop.
@app.post("/analyze")
def analyze(req: AnalyzeRequest):
    online = ONLINE_DEFAULT if req.online is None else req.online
    return state["engine"].analyze(req.content, online=online)


@app.post("/analyze/file")
async def analyze_file(request: Request, filename: str = "", online: bool | None = None):
    data = bytearray()
    async for chunk in request.stream():
        data += chunk
        if len(data) > MAX_FILE_BYTES:
            raise HTTPException(413, "That file is too large to be an email (limit 10 MB).")
    if not data:
        raise HTTPException(400, "The file is empty.")

    def work():
        raw, kind = to_raw(filename, bytes(data))
        return {**state["engine"].analyze(raw, online=ONLINE_DEFAULT if online is None else online), "input_type": kind}
    try:
        return await run_in_threadpool(work)
    except UnreadableFile as exc:
        raise HTTPException(400, str(exc)) from exc


@app.post("/predict")
def predict(req: LegacyRequest):
    result = state["engine"].analyze(req.text, online=False)
    p = result["probability"]
    return {"label": "SPAM" if result["verdict"] == "phishing" else "HAM", "confidence_score": p,
            "confidence_percentage": f"{p * 100:.2f}%", "is_spam": result["verdict"] == "phishing"}


@app.get("/health")
def health():
    engine = state.get("engine")
    return {"status": "ok" if engine else "starting", "version": __version__,
            "text_model": bool(engine and engine.text_model), "url_model": bool(engine and engine.url_model),
            "online_checks_default": ONLINE_DEFAULT,
            "providers": {"google_safe_browsing": bool(os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY")),
                          "virustotal": bool(os.environ.get("VIRUSTOTAL_API_KEY"))}}


if __name__ == "__main__":
    uvicorn.run(app, host=os.environ.get("PHISHHAWK_HOST", "127.0.0.1"), port=int(os.environ.get("PHISHHAWK_PORT", "5000")),
                access_log=False)   # its lines would hold the names of uploaded files
