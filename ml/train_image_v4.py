#!/usr/bin/env python3
"""satark-image-v4 candidate: v3 features and tree format, more generator families and more real photos.

Same 67 pixel features as v3 (ml/image_features.py, unchanged, so the browser feature code is unchanged) and the
same GBDT JSON format. What changes is the data and the weighting:

* New AI images (label 1): Rapidata/text-to-image-human-feedback-benchmark (CC BY 4.0, revision pinned below),
  about 60 text-to-image models. Adds families v3 never saw (Gemini/Nano Banana, Qwen-Image, Wan, ERNIE, FIBO,
  Luma, MAI, MiniMax, Muse, Pruna, Kling, SenseNova) and newer versions of known ones.
* New real photos (label 0): more CommonCatalog CC BY Flickr photos (per-image "Attribution License" only,
  attribution recorded) from other shards and larger resolution buckets (768-2048 px shortest side).
* Weighting: each (family, source) weighs the same; benchmark-sourced families at --bench-weight; the real class
  at --real-weight times the AI class. Several seeds are trained and merged into one GBDT (trees concatenated,
  learning rate divided by the number of seeds), which equals the average of the seed models' scores.

Held out, exactly as v3: every image of the imagen, seedream and hunyuan families. Test = v3's held-out test
(Rapidata per-model images of those families on test-side prompts vs Flickr users never used for training), so v3
and v4 are compared on the same images. test2 = newer versions of the same held-out families from the benchmark
(Imagen 4, Seedream 4.5-5.5, HunyuanImage 3.0; test-side prompts only) vs the same test real photos. External =
PD12M vs Rapidata mixed, as for v2/v3. Benchmark images of held-out families are never trained on; benchmark
prompts on the test side are dropped for training families (same prompt-side rule as v3). New real photos by
Flickr users that the v3 user hash puts in the test are never fetched; the rest follow the v3 user split.

    python ml/train_image_v4.py fetch-bench --per-model 80 --max-shards 8
    python ml/train_image_v4.py fetch-bench --per-model 80 --max-shards 30 --first-shard 17
    python ml/train_image_v4.py fetch-real --count 2000
    python ml/train_image_v4.py train
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import sys
import urllib.request
import warnings
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from ml.image_features import FEATURE_NAMES  # noqa: E402

V2 = ROOT / "ml" / ".datasets" / "image-v2"
V4 = ROOT / "ml" / ".datasets" / "image-v4"
SEED = 20261213
HELD = ("imagen", "seedream", "hunyuan")
V2_SOURCES = ("commoncatalog-cc-by", "pd12m", "oip-sd", "oip-dev", "diffusiondb", "rapidata", "rapidata-gen")
V4_SOURCES = ("rapidata-bench", "cc-by-extra")
FIELDS = ["source", "item_id", "label", "group", "generator", "licence", "url", "bytes", "sha256", "path", "attribution"]
UA = {"User-Agent": "satark-dataset-fetcher/1.0"}

BENCH_REPO = "Rapidata/text-to-image-human-feedback-benchmark"
BENCH_REVISION = "1fbf36fb97f6d9dbc8848d500ed88224dac1ffc9"
# Model name -> generator family (vendor). First key contained in the lower-cased model name wins.
FAMILY_KEYS = (
    ("imagen", "imagen"), ("seedream", "seedream"), ("hunyuan", "hunyuan"), ("nano", "gemini"), ("gemini", "gemini"),
    ("gpt", "openai"), ("dall", "openai"), ("flux", "flux"), ("grok", "aurora"), ("aurora", "aurora"),
    ("pruna", "pruna"), ("ideogram", "ideogram"), ("recraft", "recraft"), ("hidream", "hidream"), ("reve", "reve"),
    ("qwen", "qwen"), ("wan ", "wan"), ("ernie", "ernie"), ("fibo", "fibo"), ("luma", "luma"), ("mai-", "mai"),
    ("minimax", "minimax"), ("muse", "muse"), ("stable diffusion", "stable-diffusion"), ("midjourney", "midjourney"),
    ("kolors", "kolors"), ("bagel", "bagel"), ("lumina", "lumina"), ("runway", "runway"),
)
REAL_FOLDERS = ("2/least_dim_range=768-1024/aspect_ratio_bucket=5-3", "5/least_dim_range=768-1024/aspect_ratio_bucket=3-5",
                "7/least_dim_range=1024-2048/aspect_ratio_bucket=5-3", "8/least_dim_range=1024-2048/aspect_ratio_bucket=1-1")


def _unit(text: str) -> float:
    return int(hashlib.sha256(text.encode()).hexdigest()[:12], 16) / float(16 ** 12)


def _get(url: str) -> bytes:
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=900) as r:
        return r.read()


def bench_family(model: str) -> str:
    m = model.lower()
    for key, name in FAMILY_KEYS:
        if key in m:
            return name
    return re.sub(r"[^a-z0-9]+", "-", m).strip("-") or "unknown"


def _read_manifest(path: Path) -> dict[str, dict]:
    if not path.is_file():
        return {}
    with path.open(encoding="utf-8", newline="") as fh:
        return {r["item_id"]: r for r in csv.DictReader(fh)}


def _write_manifest(path: Path, rows: dict[str, dict]) -> None:
    with path.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=FIELDS); w.writeheader(); w.writerows(rows[k] for k in sorted(rows))


# ---------------------------------------------------------------------------------------------------- fetching
def fetch_bench(a) -> int:
    """Benchmark shards spread evenly over the dataset, one at a time, deleted after use; selected images kept."""
    import pyarrow.parquet as pq

    info = json.loads(_get(f"https://huggingface.co/api/datasets/{BENCH_REPO}/revision/{BENCH_REVISION}"))
    lic = [t for t in info.get("tags", []) if t.startswith("license:")]
    if lic != ["license:cc-by-4.0"]:
        raise SystemExit(f"licence tag changed: {lic}")
    shards = sorted(s["rfilename"] for s in info["siblings"] if s["rfilename"].endswith(".parquet"))
    out = V4 / "rapidata-bench"
    (out / "files").mkdir(parents=True, exist_ok=True)
    rows = _read_manifest(out / "manifest.csv")
    taken: dict[str, int] = {}
    for r in rows.values():
        m = r["generator"].split(":", 1)[1]; taken[m] = taken.get(m, 0) + 1
    for shard in shards[a.first_shard::max(1, len(shards) // a.max_shards)][: a.max_shards]:
        url = f"https://huggingface.co/datasets/{BENCH_REPO}/resolve/{BENCH_REVISION}/{shard}"
        tmp = out / "shard.parquet"
        tmp.write_bytes(_get(url))
        table = pq.read_table(tmp, columns=["prompt", "image1", "image2", "model1", "model2"]).to_pylist()
        tmp.unlink()
        for row in table:
            for side in ("1", "2"):
                img, model = row["image" + side], str(row["model" + side])
                data = img.get("bytes") if isinstance(img, dict) else None
                if not data or taken.get(model, 0) >= a.per_model:
                    continue
                sha = hashlib.sha256(data).hexdigest(); item_id = sha[:24]
                if item_id in rows:
                    continue
                ext = ("png" if data[:4] == b"\x89PNG" else "jpg" if data[:2] == b"\xff\xd8"
                       else "webp" if data[8:12] == b"WEBP" else "bin")
                if ext == "bin" or len(data) > 12 * 1024 * 1024:
                    continue
                rel = Path("rapidata-bench") / "files" / f"{item_id}.{ext}"
                (V4 / rel).write_bytes(data)
                rows[item_id] = {"source": "rapidata-bench", "item_id": item_id, "label": 1,
                                 "group": "prompt:" + hashlib.sha256(str(row["prompt"]).encode()).hexdigest()[:16],
                                 "generator": bench_family(model) + ":" + model, "licence": "CC-BY-4.0", "url": url,
                                 "bytes": len(data), "sha256": sha, "path": rel.as_posix(),
                                 "attribution": f"{BENCH_REPO}@{BENCH_REVISION} (Rapidata, CC BY 4.0)"}
                taken[model] = taken.get(model, 0) + 1
        _write_manifest(out / "manifest.csv", rows)
        print(f"{shard}: {len(rows)} images, {len(taken)} models", flush=True)
    return 0


def fetch_real(a) -> int:
    """Extra CommonCatalog CC BY photos; skips photos already in image-v2 and Flickr users of the v3 test split."""
    import pyarrow.parquet as pq
    from ml.datasets.fetch_image_sources import SOURCES, RangeFile, hf_tree, hf_url

    spec = SOURCES["commoncatalog-cc-by"]
    skip = set(_read_manifest(V2 / "commoncatalog-cc-by" / "manifest.csv"))
    out = V4 / "cc-by-extra"
    (out / "files").mkdir(parents=True, exist_ok=True)
    rows = _read_manifest(out / "manifest.csv")
    per_folder = a.count // len(REAL_FOLDERS) + 1
    for folder in REAL_FOLDERS:
        files = sorted(f["path"] for f in hf_tree(spec, folder) if f["type"] == "file" and f["path"].endswith(".parquet"))
        if not files:
            continue
        url = hf_url(spec, files[0])
        pf = pq.ParquetFile(RangeFile(url, block=8 * 1024 * 1024))
        taken = sum(1 for r in rows.values() if r["url"].startswith(url))
        for rg in range(pf.num_row_groups):
            if taken >= per_folder:
                break
            for rec in pf.read_row_group(rg, columns=["jpg", "licensename", "photoid", "uid", "pageurl", "unickname"]).to_pylist():
                if taken >= per_folder:
                    break
                if (rec.get("licensename") or "").strip() != "Attribution License":
                    continue
                item_id, group = str(rec["photoid"]), f"user-{rec['uid']}"
                if item_id in rows or item_id in skip or _unit("user" + group) >= 0.85:
                    continue
                img = rec["jpg"]
                data = img.get("bytes") if isinstance(img, dict) else img
                if not data or len(data) > 12 * 1024 * 1024:
                    continue
                rel = Path("cc-by-extra") / "files" / f"{item_id}.jpg"
                (V4 / rel).write_bytes(data)
                rows[item_id] = {"source": "cc-by-extra", "item_id": item_id, "label": 0, "group": group,
                                 "generator": "camera (Flickr YFCC100M)",
                                 "licence": "CC BY (per-image Flickr Attribution licence; dataset card CC BY 4.0)",
                                 "url": f"{url}#rowgroup={rg}", "bytes": len(data),
                                 "sha256": hashlib.sha256(data).hexdigest(), "path": rel.as_posix(),
                                 "attribution": f"{rec.get('unickname') or rec['uid']} via Flickr, CC BY: {rec.get('pageurl')}"}
                taken += 1
            _write_manifest(out / "manifest.csv", rows)
            print(f"cc-by-extra: {len(rows)} stored ({folder} rg {rg})", flush=True)
    return 0


# ---------------------------------------------------------------------------------------------------- data
def load_rows() -> list[dict]:
    rows, seen = [], set()
    for base, sources in ((V2, V2_SOURCES), (V4, V4_SOURCES)):
        for source in sources:
            for r in _read_manifest(base / source / "manifest.csv").values():
                if r["sha256"] not in seen:
                    seen.add(r["sha256"]); rows.append({**r, "_root": str(base)})
    return rows


def family(row: dict) -> str:
    src = row["source"]
    if src in ("oip-sd", "diffusiondb"):
        return "stable-diffusion"
    if src == "oip-dev":
        return "flux"
    if src in ("rapidata-gen", "rapidata-bench"):
        return row["generator"].split(":", 1)[0]
    return src


def split_of(row: dict) -> str:
    fam, src = family(row), row["source"]
    if src in ("rapidata-gen", "rapidata-bench"):
        test_side = _unit("side" + row["group"]) < 0.4
        if fam in HELD:
            return ("test" if src == "rapidata-gen" else "test2") if test_side else "dropped"
        if test_side:
            return "dropped"
    if src in ("commoncatalog-cc-by", "cc-by-extra"):
        u = _unit("user" + row["group"])
        return "train" if u < 0.70 else "val" if u < 0.85 else ("test" if src == "commoncatalog-cc-by" else "dropped")
    if src in ("pd12m", "rapidata"):
        return "external"
    if fam in HELD:
        return "test"
    return "train" if _unit("prompt" + row["group"]) < 0.85 else "val"


def _features_for(row: dict) -> list[list]:
    import numpy as np
    from PIL import Image

    from ml.image_features import extract_features
    from ml.train_image_model import _perturb

    Image.MAX_IMAGE_PIXELS = 40_000_000
    warnings.simplefilter("error", Image.DecompressionBombWarning)
    try:
        with Image.open(Path(row["_root"]) / row["path"]) as im:
            img = im.convert("RGB")
    except (OSError, ValueError, Image.DecompressionBombWarning, Image.DecompressionBombError):
        return []
    out = []
    for variant, pic in (("original", img), ("perturbed", _perturb(img, row["sha256"]))):
        f = extract_features(np.asarray(pic, dtype=np.uint8))
        if f is not None:
            out.append([row["sha256"], variant, pic.size[0], pic.size[1], *f])
    return out


def build_cache(rows: list[dict], cache: Path, workers: int) -> dict[tuple[str, str], list[float]]:
    feats: dict[tuple[str, str], list[float]] = {}
    if cache.is_file():
        with cache.open(encoding="utf-8", newline="") as fh:
            for rec in csv.DictReader(fh):
                feats[(rec["sha256"], rec["variant"])] = [float(rec[k]) for k in FEATURE_NAMES]
    done = {k[0] for k in feats}
    todo = [r for r in rows if r["sha256"] not in done]
    print(f"feature cache: {len(done)} images cached, {len(todo)} to compute", flush=True)
    if todo:
        new = not cache.is_file()
        with cache.open("a", encoding="utf-8", newline="") as fh:
            w = csv.writer(fh)
            if new:
                w.writerow(["sha256", "variant", "width", "height", *FEATURE_NAMES])
            with ProcessPoolExecutor(max_workers=workers) as pool:
                for recs in pool.map(_features_for, todo, chunksize=8):
                    w.writerows(recs)
                    for rec in recs:
                        feats[(rec[0], rec[1])] = [float(v) for v in rec[4:]]
    return feats


# ---------------------------------------------------------------------------------------------------- training
def sample_weights(train: list[dict], bench_weight: float, real_weight: float):
    import numpy as np

    key = lambda r: (r["family"], r["source"] == "rapidata-bench")
    n: dict = {}
    for r in train:
        if r["y"] == 1:
            n[key(r)] = n.get(key(r), 0) + 1
    n_ai, n_real = sum(n.values()), sum(1 for r in train if r["y"] == 0)
    raw = {k: (bench_weight if k[1] else 1.0) / n[k] for k in n}
    z = n_ai / sum(raw[k] * n[k] for k in n)
    return np.asarray([raw[key(r)] * z if r["y"] == 1 else real_weight * n_ai / n_real for r in train])


def merge(models: list[dict]) -> dict:
    """Average of K GBDTs with a shared init_logit and learning rate == one GBDT with lr/K over all trees."""
    assert len({m["init_logit"] for m in models}) == 1 and len({m["learning_rate"] for m in models}) == 1
    return {"init_logit": models[0]["init_logit"], "learning_rate": models[0]["learning_rate"] / len(models),
            "trees": [t for m in models for t in m["trees"]]}


def train(a, recs: list[dict] | None = None, extra: dict | None = None) -> int:
    import numpy as np
    from sklearn.ensemble import GradientBoostingClassifier
    from sklearn.metrics import roc_auc_score

    from ml.train_image_model import _score, _to_json

    rows = [] if recs is not None else load_rows()
    feats = build_cache(rows, a.cache, a.workers) if recs is None else {}
    recs = [] if recs is None else recs
    for row in rows:
        split = split_of(row)
        if split == "dropped":
            continue
        for variant in ("original", "perturbed"):
            x = feats.get((row["sha256"], variant))
            if x is not None:
                recs.append({"x": x, "y": int(row["label"]), "variant": variant, "split": split, "family": family(row),
                             "source": row["source"], "group": row["group"], "sha": row["sha256"]})
    splits = ("train", "val", "test", "test2", "external")
    for i, s1 in enumerate(splits):
        for s2 in splits[i + 1:]:
            g1 = {(r["source"], r["group"]) for r in recs if r["split"] == s1}
            g2 = {(r["source"], r["group"]) for r in recs if r["split"] == s2}
            h1 = {r["sha"] for r in recs if r["split"] == s1}
            h2 = {r["sha"] for r in recs if r["split"] == s2}
            if g1 & g2 or h1 & h2:
                raise SystemExit(f"group or image leakage between {s1} and {s2}")
    # Prompts: no training-family image shares a prompt with a held-out test image.
    test_prompts = {r["group"] for r in recs if r["split"] in ("test", "test2") and r["y"] == 1}
    if test_prompts & {r["group"] for r in recs if r["split"] == "train"}:
        raise SystemExit("prompt leakage into training")
    if any(r["family"] in HELD for r in recs if r["split"] in ("train", "val")):
        raise SystemExit("held-out family in training/validation")

    train_recs = [r for r in recs if r["split"] == "train"]
    X_tr = np.asarray([r["x"] for r in train_recs]); y_tr = np.asarray([r["y"] for r in train_recs])
    w = sample_weights(train_recs, a.bench_weight, a.real_weight)
    seeds = [int(s) for s in a.seeds.split(",")]
    parts = []
    for s in seeds:
        clf = GradientBoostingClassifier(n_estimators=a.trees, max_depth=a.depth, learning_rate=0.1, subsample=0.8,
                                         random_state=s).fit(X_tr, y_tr, sample_weight=w)
        parts.append(_to_json(clf, y_tr))
        print(f"seed {s} trained", flush=True)
    gbdt = merge(parts)

    def mat(split, variant="original", with_test_real=False):
        sel = [r for r in recs if r["split"] == split and r["variant"] == variant]
        if with_test_real:
            sel += [r for r in recs if r["split"] == "test" and r["y"] == 0 and r["variant"] == variant]
        return np.asarray([r["x"] for r in sel]), np.asarray([r["y"] for r in sel]), sel

    X_va, y_va, _ = mat("val")
    s_va = np.asarray(_score(gbdt, X_va))
    thresholds = {"elevated": round(float(np.quantile(s_va[y_va == 0], 0.95)), 6),
                  "high": round(float(np.quantile(s_va[y_va == 0], 0.99)), 6)}
    live = json.loads((ROOT / "ml" / "models" / "image-v3.json").read_text(encoding="utf-8"))

    def block(model, key):
        split, variant = key.split("/")
        X, y, sel = mat(split, variant, with_test_real=(split == "test2"))
        s = np.asarray(_score(model, X)); th = model["thresholds"]
        real = np.sort(s[y == 0]); cut = real[min(int(.99 * len(real)), len(real) - 1)]
        rng = np.random.default_rng(0); boot = []
        for _ in range(1000):
            i = rng.integers(0, len(y), len(y)); rr = np.sort(s[i][y[i] == 0])
            boot.append(float((s[i][y[i] == 1] > rr[min(int(.99 * len(rr)), len(rr) - 1)]).mean()))
        out = {"roc_auc": round(float(roc_auc_score(y, s)), 4), "real_n": int((y == 0).sum()), "ai_n": int(y.sum()),
               "real_high": round(float((s[y == 0] >= th["high"]).mean()), 4),
               "real_elevated_or_high": round(float((s[y == 0] >= th["elevated"]).mean()), 4),
               "ai_high": round(float((s[y == 1] >= th["high"]).mean()), 4),
               "ai_elevated_or_high": round(float((s[y == 1] >= th["elevated"]).mean()), 4),
               "ai_caught_at_1pct_real_false_alarms": round(float((s[y == 1] > cut).mean()), 4),
               "ai_caught_at_1pct_bootstrap_90ci": [round(float(np.quantile(boot, .05)), 4), round(float(np.quantile(boot, .95)), 4)],
               "by_family": {}}
        for fam in sorted({r["family"] for r in sel if r["y"] == 1}):
            m = np.asarray([r["family"] == fam and r["y"] == 1 for r in sel])
            out["by_family"][fam] = {"n": int(m.sum()), "high": round(float((s[m] >= th["high"]).mean()), 4),
                                     "elevated_or_high": round(float((s[m] >= th["elevated"]).mean()), 4)}
        return out

    fam_n: dict[str, int] = {}
    for r in train_recs:
        if r["y"] == 1 and r["variant"] == "original":
            fam_n[r["family"]] = fam_n.get(r["family"], 0) + 1
    model = {"name": a.name, "kind": "gbdt-image-provenance", "feature_names": FEATURE_NAMES, **gbdt,
             "thresholds": thresholds,
             "architecture": (f"Average of {len(seeds)} gradient-boosted tree models ({a.trees} trees each, depth "
                              f"{a.depth}; stored as one GBDT of {len(gbdt['trees'])} trees) over {len(FEATURE_NAMES)} "
                              "integer pixel-residual features of a native-resolution centre crop (max 512x512)")}
    keys = ("test/original", "test/perturbed", "test2/original", "test2/perturbed", "external/original", "external/perturbed")
    result = {"test": ("held-out generator families imagen, seedream, hunyuan. test = v3's held-out test images; test2 = "
                       "newer versions of the same families from the CC BY benchmark (test-side prompts) vs the same "
                       "test real photos; external = PD12M vs Rapidata mixed"),
              "config": {"seeds": seeds, "trees": a.trees, "depth": a.depth, "bench_weight": a.bench_weight,
                         "real_weight": a.real_weight},
              **(extra or {}),
              "train_images_original": {"real": sum(1 for r in train_recs if r["y"] == 0 and r["variant"] == "original"),
                                        "ai_by_family": dict(sorted(fam_n.items()))},
              "thresholds": thresholds, "results": {}}
    for name, m in (("satark-image-v3 (live)", live), (a.name + " candidate", model)):
        result["results"][name] = {k: block(m, k) for k in keys}
    test = result["results"][a.name + " candidate"]["test/original"]
    hasher = hashlib.sha256()
    for base, sources in ((V2, V2_SOURCES), (V4, V4_SOURCES)):
        for source in sources:
            p = base / source / "manifest.csv"
            if p.is_file():
                hasher.update(p.read_bytes())
    model["training"] = {
        "source": ("v3 data (CommonCatalog CC BY Flickr, Open Image Preferences Apache-2.0, DiffusionDB CC0, Rapidata "
                   "per-model sets CDLA-Permissive-2.0) plus Rapidata text-to-image-human-feedback-benchmark (CC BY 4.0, "
                   f"{BENCH_REVISION}) and extra CommonCatalog CC BY Flickr photos"),
        "license_policy": "only CC0, public domain, CC BY, Apache-2.0 and CDLA-Permissive-2.0 sources",
        "split": "Flickr-user-disjoint real photos; generator-family-disjoint test (" + ", ".join(HELD)
                 + "); prompt-disjoint train/validation/test; exact duplicate bytes removed",
        "dataset_sha256": hasher.hexdigest(), "seeds": seeds, "train_families": dict(sorted(fam_n.items())),
        "augmentation": "each image also as a 50-100% rescaled, JPEG q60-95 recompressed copy"
                        + ("; training/validation images also as two 0-8% cropped, 50-90% rescaled, JPEG q60-95 copies"
                           if extra and extra.get("augmented_copies") else ""),
    }
    model["metrics"] = {"test_roc_auc": test["roc_auc"], "test_real_high": test["real_high"],
                        "test_ai_high": test["ai_high"],
                        "test_ai_caught_at_1pct_real_false_alarms": test["ai_caught_at_1pct_real_false_alarms"],
                        "external_roc_auc": result["results"][a.name + " candidate"]["external/original"]["roc_auc"]}
    model["limitations"] = ("Advisory signal from low-level pixel statistics. Weak on resized, screenshotted or heavily "
                            "compressed images and on video frames. Not a verdict.")
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(model, separators=(",", ":"), sort_keys=True), encoding="utf-8")
    a.report.parent.mkdir(parents=True, exist_ok=True)
    a.report.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8", newline="\n")
    for k in keys:
        o, c = result["results"]["satark-image-v3 (live)"][k], result["results"][a.name + " candidate"][k]
        print(f"{k:20s} v3 auc {o['roc_auc']:.4f} caught {o['ai_caught_at_1pct_real_false_alarms']:.4f} real_high "
              f"{o['real_high']:.4f} | v4 auc {c['roc_auc']:.4f} caught {c['ai_caught_at_1pct_real_false_alarms']:.4f} "
              f"real_high {c['real_high']:.4f} ai_high {c['ai_high']:.4f}", flush=True)
    return 0


# ---------------------------------------------------------------------------------------------------- v5: recompression
# v5 adds AUG_COPIES extra recompressed copies of every training and validation image (real and AI). Each copy is
# keyed by the image hash, so it always sits in its source image's split. Held-out test and external images get no
# extra copies: they are scored exactly as for v3/v4 (original, and the v2 "perturbed" copy).
AUG_COPIES = ("aug1", "aug2")
# Training families split into four leave-family-out folds (held-out test families never appear).
LOFO_FOLDS = (("flux", "ideogram", "reve", "gemini", "wan", "minimax"),
              ("stable-diffusion", "aurora", "janus", "qwen", "ernie", "muse"),
              ("openai", "lumina", "runway", "pruna", "fibo", "kling-image-4-0"),
              ("midjourney", "recraft", "hidream", "mai", "luma", "sensenova-u1-5-lite"))
V5_CONFIGS = {  # name -> (augmented copies, benchmark AI, extra real photos, bench weight, real weight)
    "v3data": (False, False, False, 1.0, 1.0),
    "v3data+aug": (True, False, False, 1.0, 1.0),
    "all": (False, True, True, 1.0, 1.0),
    "all+aug": (True, True, True, 1.0, 1.0),
    "all+aug-b05": (True, True, True, 0.5, 1.0),
    "all+aug-r2": (True, True, True, 1.0, 2.0),
    "all+aug-b05-r2": (True, True, True, 0.5, 2.0),
    "v3data+real+aug": (True, False, True, 1.0, 1.0),
}


def _augment(img, key: str):
    """Deterministic mild crop (0-8% per side), rescale to 50-90% and JPEG re-save at quality 60-95."""
    import io

    from PIL import Image

    w, h = img.size
    l, t = int(w * 0.08 * _unit("cl" + key)), int(h * 0.08 * _unit("ct" + key))
    r, b = w - int(w * 0.08 * _unit("cr" + key)), h - int(h * 0.08 * _unit("cb" + key))
    img = img.crop((l, t, r, b))
    scale = 0.5 + 0.4 * _unit("ascale" + key)
    nw, nh = max(64, round(img.size[0] * scale)), max(64, round(img.size[1] * scale))
    img = img.resize((nw, nh), Image.Resampling.BICUBIC)
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=60 + int(36 * _unit("aquality" + key)))
    buf.seek(0)
    with Image.open(buf) as out:
        return out.convert("RGB")


def _aug_features_for(row: dict) -> list[list]:
    import numpy as np
    from PIL import Image

    from ml.image_features import extract_features

    Image.MAX_IMAGE_PIXELS = 40_000_000
    warnings.simplefilter("error", Image.DecompressionBombWarning)
    try:
        with Image.open(Path(row["_root"]) / row["path"]) as im:
            img = im.convert("RGB")
    except (OSError, ValueError, Image.DecompressionBombWarning, Image.DecompressionBombError):
        return []
    out = []
    for variant in AUG_COPIES:
        pic = _augment(img, variant + row["sha256"])
        f = extract_features(np.asarray(pic, dtype=np.uint8))
        if f is not None:
            out.append([row["sha256"], variant, pic.size[0], pic.size[1], *f])
    return out


def v5_records(a) -> list[dict]:
    rows = load_rows()
    feats = build_cache(rows, a.cache, a.workers)
    need = [r for r in rows if split_of(r) in ("train", "val")]
    aug: dict[tuple[str, str], list[float]] = {}
    if a.aug_cache.is_file():
        with a.aug_cache.open(encoding="utf-8", newline="") as fh:
            for rec in csv.DictReader(fh):
                aug[(rec["sha256"], rec["variant"])] = [float(rec[k]) for k in FEATURE_NAMES]
    done = {k[0] for k in aug}
    todo = [r for r in need if r["sha256"] not in done]
    print(f"augmented cache: {len(done)} images cached, {len(todo)} to compute", flush=True)
    if todo:
        new = not a.aug_cache.is_file()
        with a.aug_cache.open("a", encoding="utf-8", newline="") as fh:
            w = csv.writer(fh)
            if new:
                w.writerow(["sha256", "variant", "width", "height", *FEATURE_NAMES])
            with ProcessPoolExecutor(max_workers=a.workers) as pool:
                for i, recs in enumerate(pool.map(_aug_features_for, todo, chunksize=8)):
                    w.writerows(recs)
                    for rec in recs:
                        aug[(rec[0], rec[1])] = [float(v) for v in rec[4:]]
                    if i % 2000 == 0:
                        print(f"  {i}/{len(todo)}", flush=True)
    feats.update(aug)
    recs = []
    for row in rows:
        split = split_of(row)
        if split == "dropped":
            continue
        for variant in ("original", "perturbed", *AUG_COPIES):
            x = feats.get((row["sha256"], variant))
            if x is not None:
                recs.append({"x": x, "y": int(row["label"]), "variant": variant, "split": split, "family": family(row),
                             "source": row["source"], "group": row["group"], "sha": row["sha256"]})
    return recs


def _select(recs, aug: bool, bench: bool, real: bool) -> list[dict]:
    return [r for r in recs if (aug or r["variant"] in ("original", "perturbed"))
            and (bench or r["source"] != "rapidata-bench" or r["split"] == "test2")
            and (real or r["source"] != "cc-by-extra")]


def _fit_seed(X, y, w, seed: int, trees: int, depth: int):
    from sklearn.ensemble import GradientBoostingClassifier

    return GradientBoostingClassifier(n_estimators=trees, max_depth=depth, learning_rate=0.1, subsample=0.8,
                                      random_state=seed).fit(X, y, sample_weight=w)


def _caught(s, y) -> float:
    import numpy as np

    real = np.sort(s[y == 0]); cut = real[min(int(.99 * len(real)), len(real) - 1)]
    return float((s[y == 1] > cut).mean())


def _lofo_job(X, y, w, ev, trees, depth):
    """Fit on one fold's training data; score the fold's held-out families against validation real photos."""
    from sklearn.metrics import roc_auc_score

    clf = _fit_seed(X, y, w, SEED, trees, depth)
    out = {}
    for name, (Xe, ye) in ev.items():
        s = clf.decision_function(Xe)
        out[name] = (float(roc_auc_score(ye, s)), _caught(s, ye))
    return out


def lofo(a) -> int:
    """Leave-family-out validation over training families only. Evaluation images are identical for every config:
    the fold's families from ALL sources (train and validation splits) and validation real photos, each scored as
    original and as recompressed copies (v2 'perturbed' plus the v5 augmented copies)."""
    import numpy as np
    from joblib import Parallel, delayed

    recs = v5_records(a)
    names = a.configs.split(",") if a.configs else list(V5_CONFIGS)
    jobs, keys = [], []
    for name in names:
        aug, bench, real, bw, rw = V5_CONFIGS[name]
        pool = _select(recs, aug, bench, real)
        for fi, fold in enumerate(LOFO_FOLDS):
            tr = [r for r in pool if r["split"] == "train" and r["family"] not in fold]
            ev = {}
            for vname, variants in (("original", ("original",)), ("recompressed", ("perturbed", *AUG_COPIES))):
                sel = [r for r in recs if r["variant"] in variants and (
                    (r["y"] == 1 and r["family"] in fold and r["split"] in ("train", "val"))
                    or (r["y"] == 0 and r["split"] == "val"))]
                ev[vname] = (np.asarray([r["x"] for r in sel]), np.asarray([r["y"] for r in sel]))
            jobs.append(delayed(_lofo_job)(np.asarray([r["x"] for r in tr]), np.asarray([r["y"] for r in tr]),
                                           sample_weights(tr, bw, rw), ev, a.trees, a.depth))
            keys.append((name, fi))
    res = Parallel(n_jobs=a.jobs)(jobs)
    table = {}
    for name in names:
        per = [r for (n, _), r in zip(keys, res) if n == name]
        m = {v: {"roc_auc": round(float(np.mean([p[v][0] for p in per])), 4),
                 "caught_at_1pct": round(float(np.mean([p[v][1] for p in per])), 4),
                 "caught_by_fold": [round(p[v][1], 4) for p in per]} for v in ("original", "recompressed")}
        m["score"] = round((m["original"]["caught_at_1pct"] + m["recompressed"]["caught_at_1pct"]) / 2, 4)
        table[name] = {"config": dict(zip(("aug", "bench", "extra_real", "bench_weight", "real_weight"), V5_CONFIGS[name])), **m}
        print(f"{name:18s} score {m['score']:.4f} | orig auc {m['original']['roc_auc']:.4f} caught "
              f"{m['original']['caught_at_1pct']:.4f} | recompressed auc {m['recompressed']['roc_auc']:.4f} caught "
              f"{m['recompressed']['caught_at_1pct']:.4f}", flush=True)
    best = max(table, key=lambda n: table[n]["score"])
    out = {"criterion": "mean of LOFO caught-at-1%-real-false-alarms on original and recompressed copies",
           "folds": [list(f) for f in LOFO_FOLDS], "trees": a.trees, "depth": a.depth, "configs": table, "selected": best}
    a.lofo_report.write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8", newline="\n")
    print("selected", best)
    return 0


def train_v5(a) -> int:
    """Train the configuration chosen by lofo (read from its report) and score the held-out sets once."""
    sel = json.loads(a.lofo_report.read_text(encoding="utf-8"))["selected"]
    aug, bench, real, bw, rw = V5_CONFIGS[sel]
    a.bench_weight, a.real_weight = bw, rw
    recs = _select(v5_records(a), aug, bench, real)
    print(f"training selected config {sel}", flush=True)
    return train(a, recs=recs, extra={"lofo_selected_config": sel, "augmented_copies": list(AUG_COPIES) if aug else []})


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd")
    fb = sub.add_parser("fetch-bench")
    fb.add_argument("--per-model", type=int, default=80)
    fb.add_argument("--max-shards", type=int, default=8)
    fb.add_argument("--first-shard", type=int, default=0)
    fr = sub.add_parser("fetch-real")
    fr.add_argument("--count", type=int, default=2000)
    tr = sub.add_parser("train")
    tr.add_argument("--cache", type=Path, default=V4 / "features-v4.csv")
    tr.add_argument("--seeds", default="1,2,3")
    tr.add_argument("--trees", type=int, default=300)
    tr.add_argument("--depth", type=int, default=4)
    tr.add_argument("--bench-weight", type=float, default=0.5)
    tr.add_argument("--real-weight", type=float, default=2.0)
    tr.add_argument("--workers", type=int, default=6)
    tr.add_argument("--name", default="satark-image-v4")
    tr.add_argument("--out", type=Path, default=ROOT / "ml" / "candidates" / "image-v4-candidate.json")
    tr.add_argument("--report", type=Path, default=ROOT / "evaluation" / "image-v4-same-test.json")
    for name, fn in (("lofo", None), ("train-v5", None)):
        p = sub.add_parser(name)
        p.add_argument("--cache", type=Path, default=V4 / "features-v4.csv")
        p.add_argument("--aug-cache", type=Path, default=V4 / "features-v5-aug.csv")
        p.add_argument("--lofo-report", type=Path, default=ROOT / "evaluation" / "image-v5-lofo.json")
        p.add_argument("--trees", type=int, default=300)
        p.add_argument("--depth", type=int, default=4)
        p.add_argument("--workers", type=int, default=12)
        if name == "lofo":
            p.add_argument("--configs", default="")
            p.add_argument("--jobs", type=int, default=14)
        else:
            p.add_argument("--seeds", default="1,2,3")
            p.add_argument("--name", default="satark-image-v5")
            p.add_argument("--out", type=Path, default=ROOT / "ml" / "candidates" / "image-v5-candidate.json")
            p.add_argument("--report", type=Path, default=ROOT / "evaluation" / "image-v5-same-test.json")
    a = ap.parse_args()
    return {"fetch-bench": fetch_bench, "fetch-real": fetch_real, "train": train, "lofo": lofo, "train-v5": train_v5}.get(a.cmd or "", lambda _: ap.print_help() or 2)(a)


if __name__ == "__main__":
    raise SystemExit(main())
