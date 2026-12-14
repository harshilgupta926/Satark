#!/usr/bin/env python3
"""Train and compare static Windows PE models on EMBER2024 feature records with a temporal split.

    python -I ml/train_pe_model.py --features ml/.datasets/ember-pe-features.npz \
        --provenance ml/datasets/provenance/ember2024-pe-static.json \
        --out ml/candidates/pe-static-v1.json --report evaluation/pe_model/ember2024-pe-static-report.json \
        [--benign-dir C:/Windows/System32 --benign-dir C:/Windows/SysWOW64]

The collection weeks are sorted; the earliest weeks train the models, the next weeks choose thresholds
(validation) and the latest weeks are held out for the reported test metrics. Two model families are compared:
L2 logistic regression on log-scaled, standardized features and LightGBM gradient-boosted trees (missing-value
handling off, so every split is a plain ``x <= threshold``). The better one by validation ROC-AUC is exported to
dependency-free JSON that ml/pe_features.score_gbdt and web/src/lib/pe-model.mjs evaluate identically.
Thresholds: "high" is the lowest validation score with a false-positive rate <= 1%, "elevated" <= 5%.
``--benign-dir`` additionally scores every PE file in a local folder (read-only) as a known-benign check; only
counts and SHA-256 values are recorded. Requires numpy, scikit-learn and lightgbm.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ml import pe_features  # noqa: E402

SEED = 20261213
HIGH_FPR = 0.01
ELEVATED_FPR = 0.05
MODEL_NAME = "satark-pe-static-v1"
BENIGN_MAX_BYTES = 16 * 1024 * 1024  # keeps the pure-Python local check fast; recorded in the report


def split_weeks(weeks: list[str], test_weeks: int, val_weeks: int) -> dict[str, list[str]]:
    ordered = sorted(set(weeks))
    if len(ordered) < test_weeks + val_weeks + 2:
        raise ValueError(f"need at least {test_weeks + val_weeks + 2} weeks, found {len(ordered)}")
    return {"train": ordered[:-(test_weeks + val_weeks)], "validation": ordered[-(test_weeks + val_weeks):-test_weeks],
            "test": ordered[-test_weeks:]}


def threshold_at_fpr(benign_scores, max_fpr: float) -> float:
    """Smallest threshold t (score >= t flags) whose false-positive rate on the given benign scores is <= max_fpr."""
    import numpy as np

    ordered = np.sort(np.asarray(benign_scores, dtype=np.float64))[::-1]
    allowed = int(math.floor(max_fpr * len(ordered)))
    if allowed >= len(ordered):
        return float(ordered[-1])
    # Flag strictly above the (allowed+1)-th highest benign score.
    return float(np.nextafter(ordered[allowed], np.inf))


def metrics_at(y, scores, threshold: float) -> dict:
    import numpy as np

    y = np.asarray(y)
    flagged = np.asarray(scores) >= threshold
    tp = int((flagged & (y == 1)).sum())
    fp = int((flagged & (y == 0)).sum())
    fn = int((~flagged & (y == 1)).sum())
    tn = int((~flagged & (y == 0)).sum())
    return {"threshold": threshold, "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "recall": tp / max(1, tp + fn), "false_positive_rate": fp / max(1, fp + tn),
            "precision": tp / max(1, tp + fp)}


def evaluate(y, scores, thresholds: dict) -> dict:
    from sklearn.metrics import average_precision_score, roc_auc_score

    return {"examples": int(len(y)), "malicious": int(sum(y)), "roc_auc": float(roc_auc_score(y, scores)),
            "pr_auc": float(average_precision_score(y, scores)),
            "at_elevated_threshold": metrics_at(y, scores, thresholds["elevated"]),
            "at_high_threshold": metrics_at(y, scores, thresholds["high"])}


def log_transform(x):
    import numpy as np

    return np.sign(x) * np.log1p(np.abs(x.astype(np.float64)))


def train_linear(x_train, y_train, x_val):
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import StandardScaler

    model = make_pipeline(StandardScaler(), LogisticRegression(C=0.1, max_iter=2000, random_state=SEED))
    model.fit(log_transform(x_train), y_train)
    return model, lambda x: model.decision_function(log_transform(x))


def train_gbdt(x_train, y_train, x_val, y_val, params: dict):
    import lightgbm as lgb

    model = lgb.LGBMClassifier(**params)
    model.fit(x_train, y_train, eval_set=[(x_val, y_val)], eval_metric="auc",
              callbacks=[lgb.log_evaluation(0)])
    return model, lambda x: model.predict(x, raw_score=True)


def export_gbdt(booster) -> list[list[list]]:
    """LightGBM trees -> [[feature, threshold, left, right, leaf_value], ...] with feature -1 marking leaves."""
    trees = []
    for info in booster.dump_model()["tree_info"]:
        nodes: list[list] = []

        def add(node) -> int:
            index = len(nodes)
            nodes.append(None)
            if "leaf_value" in node:
                nodes[index] = [-1, 0.0, -1, -1, float(node["leaf_value"])]
                return index
            if node["decision_type"] != "<=" or node.get("missing_type") not in ("None", None):
                raise ValueError("only numerical <= splits without missing-value handling can be exported")
            left = add(node["left_child"])
            right = add(node["right_child"])
            nodes[index] = [int(node["split_feature"]), float(node["threshold"]), left, right, 0.0]
            return index

        add(info["tree_structure"])
        trees.append(nodes)
    return trees


def _score_benign_file(path_text: str):
    path = Path(path_text)
    try:
        data = path.read_bytes()
    except OSError:
        return None
    raw = pe_features.raw_features(data)
    if raw is None:
        return None
    return hashlib.sha256(data).hexdigest(), pe_features.vectorize(raw)


def benign_folder_check(dirs: list[Path], artifact: dict, workers: int, train_hashes: set[str]) -> dict:
    paths = []
    for directory in dirs:
        paths += sorted(str(p) for p in directory.iterdir()
                        if p.suffix.lower() in (".exe", ".dll", ".sys", ".scr", ".cpl", ".ocx") and p.is_file()
                        and p.stat().st_size <= BENIGN_MAX_BYTES)
    seen, results = set(), []
    with ProcessPoolExecutor(max_workers=workers) as pool:
        for item in pool.map(_score_benign_file, paths, chunksize=8):
            if item is None or item[0] in seen:
                continue
            seen.add(item[0])
            results.append((item[0], pe_features.score_gbdt(artifact, item[1])))
    thresholds = artifact["thresholds"]
    high = [digest for digest, score in results if score >= thresholds["high"]]
    elevated = [digest for digest, score in results if score >= thresholds["elevated"]]
    overlap = sum(1 for digest, _ in results if digest in train_hashes)
    return {"folders": [str(d) for d in dirs], "max_file_bytes": BENIGN_MAX_BYTES, "files_considered": len(paths), "unique_scoreable_pe": len(results),
            "flagged_high": len(high), "flagged_elevated_or_high": len(elevated),
            "fpr_high": len(high) / max(1, len(results)), "fpr_elevated_or_high": len(elevated) / max(1, len(results)),
            "sha256_in_ember_training_weeks": overlap, "flagged_high_sha256": sorted(high)[:50]}


def main(argv=None) -> int:
    import numpy as np

    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--features", type=Path, required=True)
    parser.add_argument("--provenance", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--test-weeks", type=int, default=3)
    parser.add_argument("--val-weeks", type=int, default=2)
    parser.add_argument("--benign-dir", type=Path, action="append", default=[])
    parser.add_argument("--workers", type=int, default=6)
    args = parser.parse_args(argv)

    data = np.load(args.features, allow_pickle=False)
    x, y, weeks, hashes = data["x"], data["y"].astype(np.int64), data["week"].astype(str), data["sha256"].astype(str)
    if list(data["feature_names"]) != pe_features.FEATURE_NAMES:
        raise SystemExit("feature matrix was built with a different feature list; re-run prepare_ember_pe.py")
    split = split_weeks(list(weeks), args.test_weeks, args.val_weeks)
    masks = {name: np.isin(weeks, chosen) for name, chosen in split.items()}
    x_tr, y_tr = x[masks["train"]], y[masks["train"]]
    x_va, y_va = x[masks["validation"]], y[masks["validation"]]
    x_te, y_te = x[masks["test"]], y[masks["test"]]
    counts = {name: {"examples": int(m.sum()), "malicious": int(y[m].sum()), "benign": int((y[m] == 0).sum())}
              for name, m in masks.items()}
    print(json.dumps({"split": split, "counts": counts}, indent=2))

    gbdt_params = {"n_estimators": 400, "learning_rate": 0.08, "num_leaves": 48, "min_child_samples": 40,
                   "subsample": 0.8, "subsample_freq": 1, "colsample_bytree": 0.5, "reg_lambda": 1.0,
                   "use_missing": False, "random_state": SEED, "n_jobs": args.workers, "verbose": -1}
    candidates = {}
    started = time.time()
    _, linear_score = train_linear(x_tr, y_tr, x_va)
    candidates["logistic_regression"] = {"score": linear_score, "seconds": round(time.time() - started, 1),
                                         "params": {"C": 0.1, "transform": "sign(x)*log1p(|x|), standardized"}}
    started = time.time()
    gbdt, gbdt_score = train_gbdt(x_tr, y_tr, x_va, y_va, gbdt_params)
    candidates["lightgbm"] = {"score": gbdt_score, "seconds": round(time.time() - started, 1),
                              "params": {k: v for k, v in gbdt_params.items() if k not in ("n_jobs", "verbose")}}

    comparison = {}
    for name, cand in candidates.items():
        val_scores = cand["score"](x_va)
        test_scores = cand["score"](x_te)
        thresholds = {"elevated": threshold_at_fpr(val_scores[y_va == 0], ELEVATED_FPR),
                      "high": threshold_at_fpr(val_scores[y_va == 0], HIGH_FPR)}
        cand["thresholds"] = thresholds
        comparison[name] = {"params": cand["params"], "train_seconds": cand["seconds"], "thresholds": thresholds,
                            "validation": evaluate(y_va, val_scores, thresholds),
                            "test": evaluate(y_te, test_scores, thresholds)}
        print(name, json.dumps({k: comparison[name][k]["roc_auc"] for k in ("validation", "test")}))

    chosen = max(comparison, key=lambda name: comparison[name]["validation"]["roc_auc"])
    if chosen != "lightgbm":
        raise SystemExit("logistic regression beat the tree model on validation; only the tree export is supported "
                         "for the browser, so review before shipping")
    thresholds = {k: round(v, 6) for k, v in candidates["lightgbm"]["thresholds"].items()}
    trees = export_gbdt(gbdt.booster_)
    provenance = json.loads(args.provenance.read_text(encoding="utf-8"))
    features_sha = hashlib.sha256(args.features.read_bytes()).hexdigest()
    test_eval = comparison["lightgbm"]["test"]
    artifact = {
        "name": MODEL_NAME,
        "kind": "gbdt-ember-pe-static",
        "architecture": f"LightGBM gradient-boosted trees ({len(trees)} trees, up to {gbdt_params['num_leaves']} "
                        f"leaves) on {pe_features.FEATURE_DIM} EMBER2024 static PE features",
        "feature_names": pe_features.FEATURE_NAMES,
        "feature_spec": "ml/pe_features.py vectorize (float32); browser port web/src/lib/pe-features.mjs",
        "init_logit": 0.0,
        "trees": trees,
        "thresholds": thresholds,
        "limitations": ("Static byte, string and header statistics of Windows PE files only; no imports, sections, "
                        "signatures or behaviour. Trained on 2024 EMBER2024 records; drifts with new malware and "
                        "packers. Advisory signal, not a probability or verdict; a low score never means safe."),
        "training": {
            "source": "EMBER2024 Win32/Win64 feature records (Apache-2.0), thrember feature version 3",
            "license_policy": "Apache-2.0 dataset metadata; no binaries downloaded or redistributed",
            "citation": provenance.get("citation"),
            "dataset_revision": next((m.get("dataset_revision") for m in provenance.get("download_manifests", [])), None),
            "archives": [a for m in provenance.get("download_manifests", []) for a in m.get("archives", [])],
            "dataset_sha256": features_sha,
            "split": (f"temporal by EMBER2024 collection week, SHA-256 deduplicated (no duplicate file across splits): train {split['train'][0]}.."
                      f"{split['train'][-1]}, validation {split['validation'][0]}..{split['validation'][-1]}, test "
                      f"{split['test'][0]}..{split['test'][-1]}"),
            "split_weeks": split,
            "split_counts": counts,
            "thresholds_chosen_on": f"validation weeks; elevated FPR <= {ELEVATED_FPR}, high FPR <= {HIGH_FPR}",
        },
        "metrics": {
            "test_roc_auc": test_eval["roc_auc"],
            "test_pr_auc": test_eval["pr_auc"],
            "test_examples": test_eval["examples"],
            "test_malicious": test_eval["malicious"],
            "at_elevated_threshold": test_eval["at_elevated_threshold"],
            "at_high_threshold": test_eval["at_high_threshold"],
        },
    }
    # Exported trees must reproduce LightGBM's own raw scores.
    sample = x_te[: min(len(x_te), 2000)]
    exported = np.array([pe_features.score_gbdt(artifact, row.tolist()) for row in sample])
    max_diff = float(np.max(np.abs(exported - gbdt.predict(sample, raw_score=True))))
    if max_diff > 1e-9:
        raise SystemExit(f"exported trees disagree with LightGBM by {max_diff}")

    report = {
        "model": MODEL_NAME,
        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "dataset": {"source": artifact["training"]["source"], "provenance": provenance.get("files") and {
            k: provenance[k] for k in ("records_kept", "benign", "malicious", "duplicate_sha256_removed", "skipped",
                                       "weeks", "download_manifests")}, "features_sha256": features_sha},
        "feature_groups": provenance.get("feature_groups"),
        "feature_dim": pe_features.FEATURE_DIM,
        "split": split, "counts": counts,
        "threshold_policy": artifact["training"]["thresholds_chosen_on"],
        "models": comparison,
        "chosen": chosen,
        "export_check": {"rows": int(len(sample)), "max_abs_diff_vs_lightgbm": max_diff},
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(artifact, separators=(",", ":")) + "\n"
    args.out.write_text(text, encoding="utf-8", newline="\n")
    report["artifact"] = {"path": str(args.out).replace("\\", "/"), "bytes": len(text.encode()),
                          "sha256": hashlib.sha256(text.encode()).hexdigest()}
    if args.benign_dir:
        report["local_benign_folder_check"] = benign_folder_check(args.benign_dir, artifact, args.workers,
                                                                  set(hashes[masks["train"]]))
        print(json.dumps({k: v for k, v in report["local_benign_folder_check"].items() if k != "flagged_high_sha256"}))
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps({name: {"val_auc": c["validation"]["roc_auc"], "test_auc": c["test"]["roc_auc"],
                             "test_high": c["test"]["at_high_threshold"]} for name, c in comparison.items()}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
