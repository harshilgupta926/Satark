"""Pixel features for SATARK's image-provenance model (Python reference for web/src/lib/image-provenance.mjs).

The features describe low-level pixel statistics that differ between camera images and AI-generated images:
co-occurrences of truncated first- and second-order pixel differences (SPAM-style residual statistics) at two
scales, residual moments, 2/4/8-pixel periodicity of residual energy, chroma residuals, red/green/blue residual sign
agreement (camera demosaicing leaves correlated residuals) and colour statistics.

Every feature is built from integer counts and sums, then a fixed sequence of floating-point divisions, so the
browser implementation produces bit-identical values for the same RGB pixels. The input is a centre crop of at most
512 x 512 pixels taken at native resolution (no resampling), with the crop origin aligned to the 8-pixel JPEG grid.
"""
from __future__ import annotations

import math

import numpy as np

CROP = 512
MIN_SIDE = 64
TRUNC = 2


def _cooc_names(prefix: str) -> list[str]:
    return [f"{prefix}_{i}" for i in range(13)]


FEATURE_NAMES: list[str] = [
    *_cooc_names("y1_d1"), *_cooc_names("y1_d2"), *_cooc_names("y2_d1"), *_cooc_names("y2_d2"),
    "y_abs_res", "y_res_m2", "y_res_kurt", "y_res_zero",
    "y_period2", "y_period4", "y_period8",
    "rg_abs_res", "rg_res_zero", "bg_abs_res", "bg_res_zero",
    "rg_sign_agree", "bg_sign_agree",
    "sat_ratio", "clip_frac",
]


def crop_box(width: int, height: int) -> tuple[int, int, int, int] | None:
    """Return (x0, y0, w, h) of the analysed centre crop, or None if the image is too small."""
    if width < MIN_SIDE or height < MIN_SIDE:
        return None
    cw, ch = min(width, CROP), min(height, CROP)
    x0 = ((width - cw) // 16) * 8
    y0 = ((height - ch) // 16) * 8
    return x0, y0, cw, ch


def _cooc(a: np.ndarray, b: np.ndarray) -> np.ndarray:
    """Counts of truncated value pairs folded so that (a, b) and (-a, -b) share one of 13 bins."""
    idx = (np.clip(a, -TRUNC, TRUNC) + TRUNC) * 5 + (np.clip(b, -TRUNC, TRUNC) + TRUNC)
    idx = np.minimum(idx, 24 - idx)
    return np.bincount(idx.ravel(), minlength=13).astype(np.int64)


def _residual_cooc(plane: np.ndarray) -> tuple[list[float], list[float]]:
    p = plane.astype(np.int64)
    d1 = _cooc(p[:, 1:-1] - p[:, :-2], p[:, 2:] - p[:, 1:-1]) + _cooc(p[1:-1, :] - p[:-2, :], p[2:, :] - p[1:-1, :])
    eh = p[:, :-2] - 2 * p[:, 1:-1] + p[:, 2:]
    ev = p[:-2, :] - 2 * p[1:-1, :] + p[2:, :]
    d2 = _cooc(eh[:, :-1], eh[:, 1:]) + _cooc(ev[:-1, :], ev[1:, :])
    t1, t2 = int(d1.sum()), int(d2.sum())
    return [int(c) / t1 for c in d1], [int(c) / t2 for c in d2]


def _half(plane: np.ndarray) -> np.ndarray:
    h, w = plane.shape[0] // 2 * 2, plane.shape[1] // 2 * 2
    p = plane[:h, :w].astype(np.int64)
    return (p[0::2, 0::2] + p[1::2, 0::2] + p[0::2, 1::2] + p[1::2, 1::2]) >> 2


def _horizontal_residual(plane: np.ndarray) -> np.ndarray:
    p = plane.astype(np.int64)
    return p[:, :-2] - 2 * p[:, 1:-1] + p[:, 2:]


def _cv(values: list[float]) -> float:
    n = len(values)
    mean = 0.0
    for v in values:
        mean += v
    mean /= n
    if mean <= 0.0:
        return 0.0
    var = 0.0
    for v in values:
        var += (v - mean) * (v - mean)
    return math.sqrt(var / n) / mean


def _period(abs_res: np.ndarray, period: int) -> float:
    """Coefficient of variation of mean |residual| across the period x period pixel phases."""
    h, w = abs_res.shape
    rows = np.arange(h) % period
    cols = (np.arange(w) + 1) % period  # residual column j belongs to crop column j + 1
    phase = rows[:, None] * period + cols[None, :]
    counts = np.bincount(phase.ravel(), minlength=period * period)
    totals = np.bincount(phase.ravel(), weights=abs_res.ravel().astype(np.float64), minlength=period * period)
    # Integer totals are exact in float64 (|res| <= 64, at most 262,144 terms).
    return _cv([float(int(totals[k])) / int(counts[k]) for k in range(period * period)])


def _sign_agree(a: np.ndarray, b: np.ndarray) -> float:
    both = (a != 0) & (b != 0)
    n = int(both.sum())
    return int(((a > 0) == (b > 0))[both].sum()) / n if n else 0.0


def extract_features(rgb: np.ndarray) -> list[float] | None:
    """Features for an H x W x 3 (or x 4) uint8 array, using the same centre crop as the browser."""
    if rgb.ndim != 3 or rgb.shape[2] < 3 or rgb.dtype != np.uint8:
        return None
    box = crop_box(rgb.shape[1], rgb.shape[0])
    if box is None:
        return None
    x0, y0, cw, ch = box
    crop = rgb[y0:y0 + ch, x0:x0 + cw, :3].astype(np.int64)
    r, g, b = crop[:, :, 0], crop[:, :, 1], crop[:, :, 2]
    y = (77 * r + 150 * g + 29 * b) >> 8
    feats: list[float] = []
    for plane in (y, _half(y)):
        d1, d2 = _residual_cooc(plane)
        feats += d1 + d2

    eh = np.clip(_horizontal_residual(y), -255, 255)
    ev = np.clip(y[:-2, :] - 2 * y[1:-1, :] + y[2:, :], -255, 255)
    n = eh.size + ev.size
    s1 = int(np.abs(eh).sum()) + int(np.abs(ev).sum())
    s2 = int((eh * eh).sum()) + int((ev * ev).sum())
    s4 = int((eh ** 4).sum()) + int((ev ** 4).sum())
    zeros = int((eh == 0).sum()) + int((ev == 0).sum())
    m2 = s2 / n
    m4 = s4 / n
    feats += [s1 / n, m2, m4 / (m2 * m2) if m2 > 0 else 0.0, zeros / n]

    abs_h = np.minimum(np.abs(eh), 64)
    feats += [_period(abs_h, 2), _period(abs_h, 4), _period(abs_h, 8)]

    for chroma in (r - g, b - g):
        ec = _horizontal_residual(chroma)
        feats += [int(np.abs(ec).sum()) / ec.size, int((ec == 0).sum()) / ec.size]

    er, eg, eb = _horizontal_residual(r), _horizontal_residual(g), _horizontal_residual(b)
    feats += [_sign_agree(er, eg), _sign_agree(eb, eg)]

    cmax = np.maximum(np.maximum(r, g), b)
    cmin = np.minimum(np.minimum(r, g), b)
    max_sum = int(cmax.sum())
    feats.append(int((cmax - cmin).sum()) / max_sum if max_sum else 0.0)
    feats.append(int(((cmax == 255) | (cmin == 0)).sum()) / cmax.size)
    return feats


def features_dict(rgb: np.ndarray) -> dict[str, float] | None:
    values = extract_features(rgb)
    return None if values is None else dict(zip(FEATURE_NAMES, values, strict=True))


def load_rgb(path_or_file) -> np.ndarray:
    """Decode an image file to RGB uint8 the way browsers draw it: no colour-profile conversion; alpha dropped."""
    from PIL import Image

    with Image.open(path_or_file) as im:
        return np.asarray(im.convert("RGB"), dtype=np.uint8)
