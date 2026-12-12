"""FastAPI service: POST /predict, GET /health, and the demo UI at /."""
from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import __version__, predict as engine

STATIC = Path(__file__).resolve().parents[2] / "static"

app = FastAPI(title="PhishGuard", version=__version__,
              description="Static phishing-URL detection. URLs are analysed, never fetched.")


class PredictRequest(BaseModel):
    url: str = Field(min_length=3, max_length=2048)


class BatchRequest(BaseModel):
    urls: list[str] = Field(min_length=1, max_length=100)


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "version": __version__, "model_loaded": engine.model_path().exists()}


@app.post("/predict")
def predict(req: PredictRequest) -> dict:
    try:
        return engine.predict(req.url)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@app.post("/predict/batch")
def predict_batch(req: BatchRequest) -> dict:
    try:
        return {"results": [engine.predict(u[:2048]) for u in req.urls]}
    except FileNotFoundError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


if STATIC.exists():
    @app.get("/", include_in_schema=False)
    def index() -> FileResponse:
        return FileResponse(STATIC / "index.html")

    app.mount("/static", StaticFiles(directory=STATIC), name="static")
