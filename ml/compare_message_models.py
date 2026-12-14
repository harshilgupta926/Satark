#!/usr/bin/env python3
"""Score production and candidate short-message models on the same external hold-out.

The hold-out is written by train_message_model.py --smishing-csv: messages no model
trained on. Each model is scored at its own thresholds, so the comparison is what a
user would see.

  python ml/compare_message_models.py --candidate ml/candidates/message-candidate.json
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

if __package__:
    from .train_message_model import feature_tokens
else:
    from train_message_model import feature_tokens

ROOT = Path(__file__).resolve().parents[1]


def evaluate(model: dict, rows: list[dict]) -> dict:
    from sklearn.metrics import roc_auc_score

    scores = [model["bias"] + sum(model["weights"].get(t, 0.0) for t in feature_tokens(r["text"])) for r in rows]
    labels = [r["label"] for r in rows]
    result = {"roc_auc": round(float(roc_auc_score(labels, scores)), 4)}
    for band in ("high", "elevated"):
        threshold = model["thresholds"][band]
        hit = [s >= threshold for s in scores]
        tp = sum(h and y == 1 for h, y in zip(hit, labels))
        fp = sum(h and y == 0 for h, y in zip(hit, labels))
        positives, negatives = sum(labels), len(labels) - sum(labels)
        result[band] = {"recall": round(tp / max(positives, 1), 4), "false_positive_rate": round(fp / max(negatives, 1), 4)}
    smishing = [s >= model["thresholds"]["elevated"] for s, r in zip(scores, rows) if r["original_label"] == "smishing"]
    result["smishing_caught_at_elevated"] = round(sum(smishing) / max(len(smishing), 1), 4)
    return result


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--candidate", required=True)
    ap.add_argument("--production", default=str(ROOT / "ml/models/message-v3.json"))
    ap.add_argument("--holdout", default=str(ROOT / "ml/candidates/message-external-holdout.jsonl"))
    a = ap.parse_args()
    rows = [json.loads(line) for line in Path(a.holdout).read_text(encoding="utf-8").splitlines() if line.strip()]
    counts = {name: sum(r["original_label"] == name for r in rows) for name in ("ham", "spam", "smishing")}
    report = {"holdout_rows": len(rows), "holdout_labels": counts}
    for name, path in (("production", a.production), ("candidate", a.candidate)):
        model = json.loads(Path(path).read_text(encoding="utf-8"))
        report[name] = {"model": model["name"], **evaluate(model, rows)}
    print(json.dumps(report, indent=1))


if __name__ == "__main__":
    main()
