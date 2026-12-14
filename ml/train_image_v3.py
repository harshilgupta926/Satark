#!/usr/bin/env python3
"""Train an AI-generated-image candidate on many generator families and test it on families it never saw.

Uses the same 67 pixel features and tree format as satark-image-v2, so the browser scorer is unchanged.

Data (licence-checked; see NOTICE.md):
* Real: CommonCatalog CC-BY Flickr photos (split by Flickr user 70/15/15), PD12M public-domain images (external).
* AI: Open Image Preferences SD 3.5 Large and FLUX.1-dev (Apache-2.0), DiffusionDB SD 1.x (CC0), Rapidata mixed
  text-2-image (Apache-2.0, external), and Rapidata per-model sets (CDLA-Permissive-2.0, fetched by
  ml/datasets/fetch_rapidata_generators.py) labelled with the model that made each image.

Held-out test: every image from the generator families in --held-families (default Imagen, Seedream, HunyuanImage)
against real photos from Flickr users not used for training. External: PD12M against Rapidata mixed, as for v2.
Training families are split by prompt (85% train, 15% validation); thresholds come from validation real photos.
The live model is scored on the same images.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from ml.image_features import FEATURE_NAMES  # noqa: E402
from ml.train_image_model import CORPUS, SEED, _features_for, _to_json, _score, _unit  # noqa: E402

SOURCES = ("commoncatalog-cc-by", "pd12m", "oip-sd", "oip-dev", "diffusiondb", "rapidata", "rapidata-gen")


def family(row: dict) -> str:
    source = row["source"]
    if source in ("oip-sd", "diffusiondb"):
        return "stable-diffusion"
    if source == "oip-dev":
        return "flux"
    if source == "rapidata-gen":
        return row["generator"].split(":", 1)[0]
    return source


def load_rows() -> list[dict]:
    rows, seen = [], set()
    for source in SOURCES:
        manifest = CORPUS / source / "manifest.csv"
        if not manifest.is_file():
            print(f"missing {manifest}", flush=True)
            continue
        with manifest.open(encoding="utf-8", newline="") as fh:
            for row in csv.DictReader(fh):
                if row["sha256"] not in seen:
                    seen.add(row["sha256"]); rows.append(row)
    return rows


def build_cache(rows: list[dict], cache: Path, workers: int) -> dict[str, list[dict]]:
    done: dict[str, list[dict]] = {}
    if cache.is_file():
        with cache.open(encoding="utf-8", newline="") as fh:
            for rec in csv.DictReader(fh):
                done.setdefault(rec["sha256"], []).append(rec)
    todo = [r for r in rows if r["sha256"] not in done]
    print(f"feature cache: {len(done)} cached, {len(todo)} to compute", flush=True)
    fields = ["source", "item_id", "label", "group", "sha256", "variant", "width", "height", *FEATURE_NAMES]
    new = not cache.is_file()
    with cache.open("a", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        if new:
            writer.writeheader()
        with ProcessPoolExecutor(max_workers=workers) as pool:
            for i, recs in enumerate(pool.map(_features_for, todo, chunksize=8)):
                writer.writerows(recs)
                for rec in recs:
                    done.setdefault(rec["sha256"], []).append(rec)
                if i % 1000 == 0:
                    print(f"  {i}/{len(todo)}", flush=True)
    return done


def main() -> int:
    import numpy as np
    from sklearn.ensemble import GradientBoostingClassifier
    from sklearn.metrics import roc_auc_score

    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--held-families", default="imagen,seedream,hunyuan")
    ap.add_argument("--cache", type=Path, default=CORPUS / "features-v3.csv")
    ap.add_argument("--trees", type=int, default=300)
    ap.add_argument("--depth", type=int, default=4)
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--name", default="satark-image-v3")
    ap.add_argument("--out", type=Path, default=ROOT / "ml" / "candidates" / "image-v3-candidate.json")
    ap.add_argument("--report", type=Path, default=ROOT / "evaluation" / "image-v3-same-test.json")
    a = ap.parse_args()
    held = set(a.held_families.split(","))

    rows = load_rows()
    meta = {r["sha256"]: r for r in rows}
    feats = build_cache(rows, a.cache, a.workers)

    # Rapidata sets share one prompt pool. Each prompt goes to one side: test-side prompts keep only held-out
    # family images (for the test), train-side prompts keep only training-family images. No prompt crosses.
    def test_side(row: dict) -> bool:
        return _unit("side" + row["group"]) < 0.4

    def split_of(row: dict) -> str:
        fam = family(row)
        if row["source"] == "rapidata-gen":
            if fam in held:
                return "test" if test_side(row) else "dropped"
            if test_side(row):
                return "dropped"
        if row["source"] == "commoncatalog-cc-by":
            u = _unit("user" + row["group"])
            return "train" if u < 0.70 else "val" if u < 0.85 else "test"
        if row["source"] in ("pd12m", "rapidata"):
            return "external"
        if fam in held:
            return "test"
        return "train" if _unit("prompt" + row["group"]) < 0.85 else "val"

    recs = []
    for sha, items in feats.items():
        row = meta.get(sha)
        if row is None:
            continue
        for rec in items:
            recs.append({"x": [float(rec[k]) for k in FEATURE_NAMES], "y": int(row["label"]), "variant": rec["variant"],
                         "split": split_of(row), "family": family(row), "source": row["source"],
                         "group": row["group"], "sha": sha})
    for s1 in ("train", "val", "test", "external"):
        for s2 in ("train", "val", "test", "external"):
            if s1 < s2:
                g1 = {(r["source"], r["group"]) for r in recs if r["split"] == s1}
                g2 = {(r["source"], r["group"]) for r in recs if r["split"] == s2}
                if g1 & g2:
                    raise SystemExit(f"group leakage between {s1} and {s2}")

    def mat(split, variant="original", pred=lambda r: True):
        sel = [r for r in recs if r["split"] == split and r["variant"] == variant and pred(r)]
        return np.asarray([r["x"] for r in sel]), np.asarray([r["y"] for r in sel]), sel

    train = [r for r in recs if r["split"] == "train"]
    X_tr, y_tr = np.asarray([r["x"] for r in train]), np.asarray([r["y"] for r in train])
    # Each generator family weighs the same in training, so one large family cannot dominate.
    fam_n = {}
    for r in train:
        if r["y"] == 1:
            fam_n[r["family"]] = fam_n.get(r["family"], 0) + 1
    n_ai, n_real = sum(fam_n.values()), int((y_tr == 0).sum())
    w = np.asarray([(n_ai / len(fam_n) / fam_n[r["family"]]) if r["y"] == 1 else n_ai / n_real for r in train])
    clf = GradientBoostingClassifier(n_estimators=a.trees, max_depth=a.depth, learning_rate=0.1, subsample=0.8,
                                     random_state=SEED).fit(X_tr, y_tr, sample_weight=w)
    gbdt = _to_json(clf, y_tr)
    X_va, y_va, _ = mat("val")
    s_va = np.asarray(_score(gbdt, X_va))
    real_va = s_va[y_va == 0]
    thresholds = {"elevated": round(float(np.quantile(real_va, 0.95)), 6), "high": round(float(np.quantile(real_va, 0.99)), 6)}

    live = json.loads((ROOT / "ml" / "models" / "archive" / "image-v2.json").read_text(encoding="utf-8"))

    def block(model: dict, split: str, variant: str) -> dict:
        X, y, sel = mat(split, variant)
        s = np.asarray(_score(model, X)); th = model["thresholds"]
        out = {"roc_auc": round(float(roc_auc_score(y, s)), 4), "real_n": int((y == 0).sum()), "ai_n": int(y.sum()),
               "real_high": round(float((s[y == 0] >= th["high"]).mean()), 4),
               "real_elevated_or_high": round(float((s[y == 0] >= th["elevated"]).mean()), 4),
               "ai_high": round(float((s[y == 1] >= th["high"]).mean()), 4),
               "ai_elevated_or_high": round(float((s[y == 1] >= th["elevated"]).mean()), 4)}
        real = np.sort(s[y == 0])
        cut = real[min(int(.99 * len(real)), len(real) - 1)]
        out["ai_caught_at_1pct_real_false_alarms"] = round(float((s[y == 1] > cut).mean()), 4)
        out["by_family"] = {}
        for fam in sorted({r["family"] for r in sel if r["y"] == 1}):
            m = np.asarray([r["family"] == fam and r["y"] == 1 for r in sel])
            out["by_family"][fam] = {"n": int(m.sum()), "high": round(float((s[m] >= th["high"]).mean()), 4),
                                     "elevated_or_high": round(float((s[m] >= th["elevated"]).mean()), 4)}
        return out

    model = {"name": a.name, "kind": "gbdt-image-provenance", "feature_names": FEATURE_NAMES, **gbdt,
             "thresholds": thresholds,
             "architecture": f"Gradient-boosted trees ({a.trees} trees, depth {a.depth}) over {len(FEATURE_NAMES)} integer "
                             "pixel-residual features of a native-resolution centre crop (max 512x512)"}
    result = {"test": f"held-out generator families {sorted(held)} vs unseen Flickr users; external PD12M vs Rapidata mixed",
              "train_families": dict(sorted(fam_n.items())), "thresholds": thresholds, "results": {}}
    for name, m in (("satark-image-v2 (live)", live), (a.name + " candidate", model)):
        result["results"][name] = {k: block(m, *k.split("/")) for k in ("test/original", "test/perturbed", "external/original", "external/perturbed")}
    test = result["results"][a.name + " candidate"]["test/original"]
    X_te, y_te, _ = mat("test")
    s_te = np.asarray(_score(model, X_te))

    def rate(thr):
        p = s_te >= thr; tp = int((p & (y_te == 1)).sum()); fp = int((p & (y_te == 0)).sum())
        fn = int((~p & (y_te == 1)).sum()); tn = int((~p & (y_te == 0)).sum())
        return {"threshold": thr, "recall": tp / max(tp + fn, 1), "false_positive_rate": fp / max(fp + tn, 1),
                "precision": tp / max(tp + fp, 1), "tp": tp, "fp": fp, "fn": fn, "tn": tn}

    hasher = hashlib.sha256()
    for source in SOURCES:
        p = CORPUS / source / "manifest.csv"
        if p.is_file():
            hasher.update(p.read_bytes())
    model["training"] = {
        "source": ("CommonCatalog CC-BY Flickr photos (CC BY) and PD12M (public domain/CC0) vs Open Image Preferences "
                   "SD 3.5/FLUX.1-dev (Apache-2.0), DiffusionDB (CC0-1.0), Rapidata mixed (Apache-2.0) and Rapidata "
                   "per-model sets (CDLA-Permissive-2.0)"),
        "license_policy": "only CC0, public domain, CC BY, Apache-2.0 and CDLA-Permissive-2.0 sources",
        "split": ("group-disjoint: Flickr-user-disjoint real photos; generator-family-disjoint test (" + ", ".join(sorted(held))
                  + "); prompt-disjoint train/validation; exact duplicate bytes removed"),
        "dataset_sha256": hasher.hexdigest(), "seed": SEED, "train_families": dict(sorted(fam_n.items())),
        "augmentation": "each image also as a 50-100% rescaled, JPEG q60-95 recompressed copy",
    }
    model["metrics"] = {"test_roc_auc": test["roc_auc"], "test_examples": int(len(y_te)),
                        "at_high_threshold": rate(thresholds["high"]), "at_elevated_threshold": rate(thresholds["elevated"]),
                        "external_roc_auc": result["results"][a.name + " candidate"]["external/original"]["roc_auc"]}
    model["limitations"] = ("Advisory signal from low-level pixel statistics. Weak on resized, screenshotted or heavily "
                            "compressed images and on video frames. Not a verdict.")
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(model, separators=(",", ":"), sort_keys=True), encoding="utf-8")
    a.report.parent.mkdir(parents=True, exist_ok=True)
    a.report.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(result, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
