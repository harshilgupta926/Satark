#!/usr/bin/env python3
"""Train and evaluate SATARK's image-provenance candidate ("does this image look AI-generated?").

Input: the licence-reviewed corpus fetched by ml/datasets/fetch_image_sources.py (ml/.datasets/image-v2/).
Features: ml/image_features.py (identical in the browser). Model: small gradient-boosted trees exported to JSON.

Splits never share a generator, Flickr user or prompt between training and the held-out test:
  train/val : real CommonCatalog CC-BY photos (user-disjoint) vs Stable Diffusion 3.5 Large (Open Image Preferences)
              and Stable Diffusion 1.x (DiffusionDB)
  test      : unseen Flickr users vs FLUX.1-dev images (a generator never seen in training or validation)
  external  : PD12M public-domain images vs Rapidata images (different organisations and generators)
Thresholds are chosen on validation real images only. Each training image also contributes a rescaled and
JPEG-recompressed copy so file-format and resolution cues are weakened.

    python ml/train_image_model.py --out ml/candidates/image-candidate.json --report evaluation/image_model_report.json
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import sys
import warnings
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ml.image_features import FEATURE_NAMES, extract_features  # noqa: E402
from ml.train_pdf_v2 import _export_tree, score_gbdt_json  # noqa: E402

SEED = 20261213
CORPUS = ROOT / "ml" / ".datasets" / "image-v2"
SOURCES = ("commoncatalog-cc-by", "oip-sd", "diffusiondb", "oip-dev", "pd12m", "rapidata")
LEARNING_RATE = 0.1
MAX_PIXELS = 40_000_000


def _unit(text: str) -> float:
    return int(hashlib.sha256(text.encode()).hexdigest()[:12], 16) / float(16 ** 12)


def _perturb(img, key: str):
    """Deterministic rescale (50-100%) and JPEG recompression (quality 60-95) keyed by the image hash."""
    from PIL import Image

    scale = 0.5 + 0.5 * _unit("scale" + key)
    quality = 60 + int(36 * _unit("quality" + key))
    w, h = img.size
    nw, nh = max(64, round(w * scale)), max(64, round(h * scale))
    if min(nw, nh) >= 256:
        img = img.resize((nw, nh), Image.Resampling.BICUBIC)
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=quality)
    buf.seek(0)
    with Image.open(buf) as out:
        return out.convert("RGB")


def _features_for(row: dict) -> list[dict]:
    import numpy as np
    from PIL import Image

    Image.MAX_IMAGE_PIXELS = MAX_PIXELS
    warnings.simplefilter("error", Image.DecompressionBombWarning)
    try:
        with Image.open(CORPUS / row["path"]) as im:
            img = im.convert("RGB")
    except (OSError, ValueError, Image.DecompressionBombWarning, Image.DecompressionBombError):
        return []
    out = []
    for variant, pic in (("original", img), ("perturbed", _perturb(img, row["sha256"]))):
        feats = extract_features(np.asarray(pic, dtype=np.uint8))
        if feats is not None:
            out.append({**{k: row[k] for k in ("source", "item_id", "label", "group", "sha256")},
                        "variant": variant, "width": pic.size[0], "height": pic.size[1],
                        **dict(zip(FEATURE_NAMES, feats, strict=True))})
    return out


def build_cache(cache: Path, workers: int) -> None:
    rows, seen = [], set()
    for source in SOURCES:
        manifest = CORPUS / source / "manifest.csv"
        if not manifest.is_file():
            continue
        with manifest.open(encoding="utf-8", newline="") as fh:
            for row in csv.DictReader(fh):
                if row["sha256"] in seen:  # exact duplicate bytes are kept once
                    continue
                seen.add(row["sha256"])
                rows.append(row)
    done = {}
    if cache.is_file():
        with cache.open(encoding="utf-8", newline="") as fh:
            for rec in csv.DictReader(fh):
                done.setdefault(rec["sha256"], []).append(rec)
    todo = [r for r in rows if r["sha256"] not in done]
    print(f"feature cache: {len(done)} cached, {len(todo)} to compute", flush=True)
    fields = ["source", "item_id", "label", "group", "sha256", "variant", "width", "height", *FEATURE_NAMES]
    new_file = not cache.is_file()
    with cache.open("a", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        if new_file:
            writer.writeheader()
        with ProcessPoolExecutor(max_workers=workers) as pool:
            for i, recs in enumerate(pool.map(_features_for, todo, chunksize=8)):
                writer.writerows(recs)
                if i % 500 == 0:
                    print(f"  {i}/{len(todo)}", flush=True)


def assign_split(rec: dict, diffusion_val_part: str) -> str:
    source, group = rec["source"], rec["group"]
    if source == "commoncatalog-cc-by":
        u = _unit("user" + group)
        return "train" if u < 0.70 else "val" if u < 0.85 else "test"
    if source == "oip-sd":
        return "train" if _unit("prompt" + group) < 0.85 else "val"
    if source == "diffusiondb":
        return "val" if group == diffusion_val_part else "train"
    if source == "oip-dev":
        return "test"
    return "external"


def _rates(y, s, threshold: float) -> dict:
    import numpy as np

    pred = s >= threshold
    tp = int((pred & (y == 1)).sum())
    fp = int((pred & (y == 0)).sum())
    fn = int((~pred & (y == 1)).sum())
    tn = int((~pred & (y == 0)).sum())
    return {"threshold": round(float(threshold), 6), "recall": tp / max(tp + fn, 1),
            "false_positive_rate": fp / max(fp + tn, 1), "precision": tp / max(tp + fp, 1),
            "tp": tp, "fp": fp, "fn": fn, "tn": tn, "n": int(np.size(y))}


def _block(y, s, thresholds: dict) -> dict:
    from sklearn.metrics import average_precision_score, roc_auc_score

    out = {"examples": int(len(y)), "ai_generated": int(y.sum()), "real": int((y == 0).sum())}
    if 0 < y.sum() < len(y):
        out["roc_auc"] = float(roc_auc_score(y, s))
        out["pr_auc"] = float(average_precision_score(y, s))
    out["at_elevated_threshold"] = _rates(y, s, thresholds["elevated"])
    out["at_high_threshold"] = _rates(y, s, thresholds["high"])
    return out


def _to_json(clf, y_train) -> dict:
    import numpy as np

    prior = float(np.clip(y_train.mean(), 1e-6, 1 - 1e-6))
    return {"init_logit": round(float(np.log(prior / (1 - prior))), 6), "learning_rate": LEARNING_RATE,
            "trees": [_export_tree(est[0]) for est in clf.estimators_]}


def _score(gbdt: dict, X) -> list[float]:
    return [score_gbdt_json(gbdt, list(map(float, row))) for row in X]


def main() -> None:
    import numpy as np
    from sklearn.linear_model import LogisticRegression
    from sklearn.metrics import roc_auc_score
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import StandardScaler

    from ml.training_validation import validate_binary_splits

    ap = argparse.ArgumentParser()
    ap.add_argument("--cache", type=Path, default=CORPUS / "features.csv")
    ap.add_argument("--out", type=Path, default=ROOT / "ml" / "candidates" / "image-candidate.json")
    ap.add_argument("--report", type=Path, default=ROOT / "evaluation" / "image_model_report.json")
    ap.add_argument("--workers", type=int, default=6)
    args = ap.parse_args()

    build_cache(args.cache, args.workers)
    with args.cache.open(encoding="utf-8", newline="") as fh:
        recs = list(csv.DictReader(fh))
    parts = sorted({r["group"] for r in recs if r["source"] == "diffusiondb"}, key=lambda g: int(g.split("-")[1]))
    val_part = parts[-1] if len(parts) > 1 else ""
    for r in recs:
        r["split"] = assign_split(r, val_part)
        r["y"] = int(r["label"])

    def matrix(split: str, variant: str = "original", sources: tuple[str, ...] | None = None):
        sel = [r for r in recs if r["split"] == split and r["variant"] == variant
               and (sources is None or r["source"] in sources)]
        X = np.asarray([[float(r[k]) for k in FEATURE_NAMES] for r in sel], dtype=np.float64)
        return X, np.asarray([r["y"] for r in sel], dtype=int), sel

    train = [r for r in recs if r["split"] == "train"]  # both variants
    X_tr = np.asarray([[float(r[k]) for k in FEATURE_NAMES] for r in train])
    y_tr = np.asarray([r["y"] for r in train], dtype=int)
    X_va, y_va, _ = matrix("val")
    X_te, y_te, sel_te = matrix("test")
    X_ex, y_ex, sel_ex = matrix("external")
    validate_binary_splits({"train": y_tr, "val": y_va, "test": y_te, "external": y_ex}, min_per_class=50)

    def _fit(X, y):
        from sklearn.ensemble import GradientBoostingClassifier

        return GradientBoostingClassifier(n_estimators=150, max_depth=3, learning_rate=LEARNING_RATE, subsample=0.8,
                                          random_state=SEED).fit(X, y)

    # No identity overlap across splits (users, prompts, parts, image hashes).
    keys = {s: {(r["source"], r["group"]) for r in recs if r["split"] == s} for s in ("train", "val", "test", "external")}
    hashes = {s: {r["sha256"] for r in recs if r["split"] == s} for s in keys}
    for a in keys:
        for b in keys:
            if a < b and (keys[a] & keys[b] or hashes[a] & hashes[b]):
                raise SystemExit(f"group or image leakage between {a} and {b}")

    clf = _fit(X_tr, y_tr)
    gbdt = _to_json(clf, y_tr)
    s_va = np.asarray(_score(gbdt, X_va))
    real_va = np.sort(s_va[y_va == 0])
    thresholds = {"elevated": round(float(np.quantile(real_va, 0.95)), 6),
                  "high": round(float(np.quantile(real_va, 0.99)), 6)}

    def evaluate(split: str, variant: str) -> dict:
        X, y, sel = matrix(split, variant)
        s = np.asarray(_score(gbdt, X))
        block = _block(y, s, thresholds)
        block["by_source"] = {}
        for src in sorted({r["source"] for r in sel}):
            m = np.asarray([r["source"] == src for r in sel])
            sub = _rates(y[m], s[m], thresholds["high"])
            sub_e = _rates(y[m], s[m], thresholds["elevated"])
            key = "flag_rate"
            block["by_source"][src] = {"n": int(m.sum()), "label": int(y[m][0]),
                                       f"{key}_high": (sub["tp"] + sub["fp"]) / max(int(m.sum()), 1),
                                       f"{key}_elevated": (sub_e["tp"] + sub_e["fp"]) / max(int(m.sum()), 1)}
        return block

    # Baseline: a linear model on the same features, to check the trees earn their complexity.
    lr = make_pipeline(StandardScaler(), LogisticRegression(max_iter=2000)).fit(X_tr, y_tr)
    baseline = {"test_roc_auc": float(roc_auc_score(y_te, lr.decision_function(X_te))),
                "external_roc_auc": float(roc_auc_score(y_ex, lr.decision_function(X_ex)))}

    # Leave-one-generator-out: retrain without one AI source, score that source against held-out real images.
    logo = {}
    gen_sources = ["oip-sd", "diffusiondb"]
    for held in gen_sources:
        keep = np.asarray([r["source"] != held for r in train])
        g2 = _to_json(_fit(X_tr[keep], y_tr[keep]), y_tr[keep])
        Xv, yv, selv = matrix("val")
        vmask = np.asarray([r["source"] != held for r in selv])
        sv = np.asarray(_score(g2, Xv[vmask]))
        th = float(np.quantile(sv[yv[vmask] == 0], 0.99))
        held_rows = [r for r in recs if r["source"] == held and r["variant"] == "original"]
        Xh = np.asarray([[float(r[k]) for k in FEATURE_NAMES] for r in held_rows])
        real_te = X_te[y_te == 0]
        s_h, s_r = np.asarray(_score(g2, Xh)), np.asarray(_score(g2, real_te))
        yy = np.r_[np.ones(len(s_h), int), np.zeros(len(s_r), int)]
        logo[held] = {"roc_auc_vs_test_real": float(roc_auc_score(yy, np.r_[s_h, s_r])),
                      "recall_at_val_1pct_fpr": float((s_h >= th).mean()), "n": len(held_rows)}

    test, external = evaluate("test", "original"), evaluate("external", "original")
    report = {
        "model": "satark-image-v2 (candidate)",
        "feature_count": len(FEATURE_NAMES),
        "thresholds": thresholds,
        "threshold_rule": "elevated = 95th and high = 99th percentile of validation real-image scores",
        "split_counts": {s: {"real": int(sum(1 for r in recs if r["split"] == s and r["variant"] == "original" and r["y"] == 0)),
                             "ai_generated": int(sum(1 for r in recs if r["split"] == s and r["variant"] == "original" and r["y"] == 1))}
                         for s in ("train", "val", "test", "external")},
        "validation": _block(y_va, s_va, thresholds),
        "held_out_test": test,
        "held_out_test_recompressed": evaluate("test", "perturbed"),
        "external": external,
        "external_recompressed": evaluate("external", "perturbed"),
        "leave_one_generator_out": logo,
        "logistic_regression_baseline": baseline,
    }
    print(json.dumps({k: report[k] for k in ("split_counts", "thresholds")}, indent=1))
    for k in ("validation", "held_out_test", "held_out_test_recompressed", "external", "external_recompressed"):
        b = report[k]
        print(k, "auc", round(b.get("roc_auc", float("nan")), 4), "high", {x: round(b["at_high_threshold"][x], 4) for x in ("recall", "false_positive_rate")},
              "elev", {x: round(b["at_elevated_threshold"][x], 4) for x in ("recall", "false_positive_rate")})
        if "by_source" in b:
            print("   ", json.dumps(b["by_source"]))
    print("logo", json.dumps(logo), "baseline", json.dumps(baseline))

    source_counts = {}
    for r in recs:
        if r["variant"] == "original":
            source_counts.setdefault(r["source"], {"real": 0, "ai_generated": 0})["ai_generated" if r["y"] else "real"] += 1
    model = {
        "name": "satark-image-v2",
        "kind": "gbdt-image-provenance",
        "architecture": f"Gradient-boosted trees ({len(gbdt['trees'])} trees, depth 3) over {len(FEATURE_NAMES)} integer "
                        "pixel-residual features of a native-resolution centre crop (max 512x512)",
        "feature_names": FEATURE_NAMES,
        **gbdt,
        "thresholds": thresholds,
        "training": {
            "source": "CommonCatalog CC-BY Flickr photos (CC BY) vs Open Image Preferences SD3.5 Large (Apache-2.0) "
                      "and DiffusionDB SD 1.x (CC0-1.0); test FLUX.1-dev (Apache-2.0); external PD12M "
                      "(public domain/CC0) vs Rapidata (Apache-2.0)",
            "license_policy": "only CC0, public domain, CC BY and Apache-2.0 sources; NC and unknown-licence data rejected",
            "split": "group-disjoint: Flickr-user-disjoint real photos; generator-disjoint test (FLUX.1-dev) and "
                     "organisation-disjoint external set; exact duplicate bytes removed",
            "augmentation": "each training image also as a 50-100% rescaled, JPEG q60-95 recompressed copy",
            "seed": SEED,
            "source_counts": source_counts,
            "feature_cache_sha256": hashlib.sha256(args.cache.read_bytes()).hexdigest(),
        },
        "metrics": {
            "test_roc_auc": test.get("roc_auc"),
            "test_examples": test["examples"],
            "at_high_threshold": test["at_high_threshold"],
            "at_elevated_threshold": test["at_elevated_threshold"],
            "external_roc_auc": external.get("roc_auc"),
            "external_at_high_threshold": external["at_high_threshold"],
        },
        "limitations": "Advisory signal from low-level pixel statistics; trained on a few generators; weak on resized, "
                       "screenshotted or heavily compressed images and on video frames. Not a verdict.",
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(model, separators=(",", ":"), sort_keys=True), encoding="utf-8")
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {args.out} ({args.out.stat().st_size} bytes) and {args.report}")


if __name__ == "__main__":
    main()
