"""Python inference for SATARK's currently approved advisory models.

The active set includes URL-hostname, full-URL, short-message, email, PDF-structure, static Windows-PE and
image-provenance advisory models. Every abstention is no signal, never a safe verdict, and every score is a signal,
never a verdict.
"""
from __future__ import annotations

import json
import math
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

from ml import train_message_model as _message
from ml import train_url_model as _url
from ml import train_url_full_model as _url_full
from ml import train_pdf_v2 as _pdf
from ml import pe_features as _pe

MODEL_DIR = Path(__file__).resolve().parent / "models"
EMAIL_MIN_CHARS = 300
_FILES = {"url": "url-host-v6.json", "url_full": "url-full-v3.json", "message": "message-v2.json", "email": "email-v3.json",
          "pdf": "pdf-v2.json", "pe": "pe-static-v1.json",
          "image": "image-v3.json"}


@lru_cache(maxsize=None)
def load_model(kind: str) -> dict[str, Any]:
    return json.loads((MODEL_DIR / _FILES[kind]).read_text(encoding="utf-8"))


def model_versions() -> dict[str, str]:
    """Return identifiers for the active learned models."""
    return {kind: load_model(kind)["name"] for kind in _FILES}


def _decide(model: dict[str, Any], tokens, kind: str) -> dict[str, Any]:
    score = model["bias"] + sum(model["weights"].get(t, 0.0) for t in tokens)
    band = "high" if score >= model["thresholds"]["high"] else "elevated" if score >= model["thresholds"]["elevated"] else "low"
    return {"score": score, "band": band, "model": kind, "version": model["name"]}


def score_host(raw_host: str | None) -> dict[str, Any] | None:
    host = str(raw_host or "").lower().removeprefix("www.").rstrip(".")
    if not re.fullmatch(r"[a-z0-9._-]+", host) or len(host) > 253:
        return None
    labels = host.split(".")
    if any(not label or len(label) > 63 or label.startswith("-") or label.endswith("-") for label in labels):
        return None
    return _decide(load_model("url"), _url.feature_tokens(_url.doc(host)), "url")



def score_url(raw_url: str | None) -> dict[str, Any] | None:
    """Score a whole URL (host, path and query) with the full-URL model."""
    parts = _url_full.split_url(str(raw_url or ""))
    if parts is None:
        return None
    labels = parts[0].split(".")
    if any(not label or len(label) > 63 or label.startswith("-") or label.endswith("-") for label in labels):
        return None
    if _url.registered_domain(parts[0]) in _popular_domains():
        # Most popular sites and brands' own domains get no learned link score (see ml/build_popular_domains.py);
        # lookalikes of them are caught by the impersonation check instead.
        return {"score": 0.0, "band": "low", "model": "popular_domain", "version": load_model("url_full")["name"]}
    return _decide(load_model("url_full"), _url_full.feature_tokens(parts), "url_full")


@lru_cache(maxsize=None)
def _popular_domains() -> frozenset[str]:
    return frozenset(json.loads((MODEL_DIR / "popular-domains.json").read_text(encoding="utf-8"))["domains"])

def score_message(raw_text: str | None) -> dict[str, Any] | None:
    """Score short SMS-like text with UCI-only weights and longer text with the email model."""
    stripped = str(raw_text or "").strip()
    if not stripped:
        return None
    kind = "email" if len(stripped) >= EMAIL_MIN_CHARS else "message"
    model = load_model(kind)
    return _decide(model, _message.feature_tokens(stripped[: model.get("max_chars", 3000)]), kind)


def score_pdf(stats: dict[str, Any]) -> dict[str, Any] | None:
    model = load_model("pdf")
    try:
        values = [stats[name] for name in model["feature_names"]]
        if any(isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value)
               for value in values):
            return None
        score = _pdf.score_gbdt_json(model, [float(value) for value in values])
    except (KeyError, TypeError, ValueError, OverflowError):
        return None
    band = "high" if score >= model["thresholds"]["high"] else "elevated" if score >= model["thresholds"]["elevated"] else "low"
    return {"score": score, "band": band, "model": "pdf", "version": model["name"]}


def score_pe(data: bytes) -> dict[str, Any] | None:
    """Static EMBER2024 model for Windows PE bytes; None (no signal) unless the PE headers are complete.

    Mirrors web/src/lib/pe-model.mjs. A "low" band is not a safety verdict.
    """
    raw = _pe.raw_features(data)
    if raw is None:
        return None
    model = load_model("pe")
    score = _pe.score_gbdt(model, _pe.vectorize(raw))
    band = "high" if score >= model["thresholds"]["high"] else "elevated" if score >= model["thresholds"]["elevated"] else "low"
    return {"score": score, "band": band, "model": "pe", "version": model["name"]}


def score_image(features: Any) -> dict[str, Any] | None:
    """Score image-provenance features (ml/image_features.py order, or a dict keyed by feature name).

    Returns None (no signal) for missing, non-numeric or non-finite features.
    """
    model = load_model("image")
    names = model["feature_names"]
    if isinstance(features, dict):
        values = [features.get(name) for name in names]
    elif isinstance(features, (list, tuple)):
        values = list(features)
    else:
        return None
    if len(values) != len(names) or any(
            isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) for v in values):
        return None
    score = _pdf.score_gbdt_json(model, [float(v) for v in values])
    band = "high" if score >= model["thresholds"]["high"] else "elevated" if score >= model["thresholds"]["elevated"] else "low"
    return {"score": score, "band": band, "model": "image", "version": model["name"]}


def score_image_pixels(rgb: Any) -> dict[str, Any] | None:
    """Score an H x W x 3 uint8 array using the same centre crop and features as the browser."""
    from ml.image_features import extract_features

    features = extract_features(rgb)
    return None if features is None else score_image(features)
