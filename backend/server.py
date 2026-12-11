"""FastAPI real-time inference server for the Chrome Manifest V3 extension."""

from __future__ import annotations

import json
import pathlib
import time
from contextlib import asynccontextmanager
from typing import Any

import joblib
import pandas as pd
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from .features import FEATURE_NAMES, build_signal_report, extract_combined_features

MODELS_DIR = pathlib.Path(__file__).resolve().parent / "models"
MODEL_PATH = MODELS_DIR / "best_model.joblib"

_artifact: dict[str, Any] | None = None


@asynccontextmanager
async def lifespan(_app: FastAPI):
    global _artifact
    if MODEL_PATH.exists():
        _artifact = joblib.load(MODEL_PATH)
    yield


app = FastAPI(
    title="Phishing Detection Chrome Extension ML Engine",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)


class AnalyzeRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=4096)
    dom_signals: dict[str, Any] | None = None


def _get_artifact() -> dict[str, Any]:
    global _artifact
    if _artifact is None:
        if not MODEL_PATH.exists():
            raise HTTPException(
                status_code=503,
                detail="Trained model not found. Run `python -m backend.train` first.",
            )
        _artifact = joblib.load(MODEL_PATH)
    return _artifact


@app.get("/api/health")
def health() -> dict[str, Any]:
    return {"status": "ok", "model_ready": MODEL_PATH.exists()}


@app.get("/api/metrics")
def metrics() -> dict[str, Any]:
    meta_path = MODELS_DIR / "metadata.json"
    if not meta_path.exists():
        raise HTTPException(status_code=404, detail="Model metadata not found.")
    with open(meta_path, "r", encoding="utf-8") as f:
        return json.load(f)


@app.post("/api/analyze")
def analyze(payload: AnalyzeRequest) -> dict[str, Any]:
    artifact = _get_artifact()
    t0 = time.perf_counter()
    try:
        feats = extract_combined_features(payload.url, payload.dom_signals)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    feature_names = artifact.get("feature_names", list(FEATURE_NAMES))
    X = pd.DataFrame([feats], columns=feature_names)
    phishing_prob = float(artifact["model"].predict_proba(X)[0, 1])
    latency_ms = (time.perf_counter() - t0) * 1000.0

    threshold = float(artifact.get("threshold", 0.5))
    verdict = "PHISHING" if phishing_prob >= threshold else "SAFE"
    if phishing_prob >= 0.75:
        risk_level = "High"
    elif phishing_prob >= 0.40:
        risk_level = "Moderate"
    else:
        risk_level = "Low"

    signals = build_signal_report(payload.url, feats, payload.dom_signals)
    return {
        "url": payload.url,
        "verdict": verdict,
        "phishing_probability": round(phishing_prob, 6),
        "safe_probability": round(1.0 - phishing_prob, 6),
        "risk_level": risk_level,
        "model_name": artifact["model_name"],
        "feature_count": len(feature_names),
        "latency_ms": round(latency_ms, 3),
        "signals": signals,
    }


def main() -> None:
    import uvicorn

    uvicorn.run("backend.server:app", host="127.0.0.1", port=8085, reload=False)


if __name__ == "__main__":
    main()
