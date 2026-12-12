"""Load the trained model and score URLs."""
from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path

import joblib

from .features import explain, parse, to_vector

THRESHOLD = float(os.getenv("PHISH_THRESHOLD", "0.5"))


def model_path() -> Path:
    return Path(os.getenv("PHISH_MODEL_PATH", "models/model.joblib"))


@lru_cache(maxsize=1)
def _bundle():
    path = model_path()
    if not path.exists():
        raise FileNotFoundError(f"Model not found at {path}. Run `make train` first.")
    return joblib.load(path)


def reset_cache() -> None:
    _bundle.cache_clear()


def verdict(score: float) -> str:
    if score >= max(THRESHOLD, 0.7):
        return "phishing"
    if score >= THRESHOLD * 0.6:
        return "suspicious"
    return "likely_safe"


def predict(url: str) -> dict:
    """Score one URL. The URL is analysed as text and never requested."""
    score = float(_bundle()["model"].predict_proba([to_vector(url)])[0][1])
    u = parse(url)
    return {
        "url": url,
        "score": round(score, 4),
        "verdict": verdict(score),
        "parts": {
            "scheme": u.scheme, "subdomain": u.subdomain,
            "registered_domain": u.registered_domain,
            "path": u.path + (f"?{u.query}" if u.query else ""),
        },
        "reasons": explain(url),
    }
