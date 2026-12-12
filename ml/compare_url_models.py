#!/usr/bin/env python3
"""Score URL-host models on the same labelled test split, each at its own thresholds.

The split comes from train_url_model.py --test-out. It is domain-disjoint from the
candidate's training data; the production model may have trained on some of these
hosts, so the comparison favours production.

  python -m ml.compare_url_models --test ml/candidates/url-host-test.txt \
      --model ml/models/url-host-v3.json --model ml/candidates/url-host-candidate.json
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

if __package__:
    from .train_url_model import doc, feature_tokens
else:  # pragma: no cover - script use
    from train_url_model import doc, feature_tokens


def evaluate(model: dict, rows: list[tuple[int, str]]) -> dict:
    from sklearn.metrics import roc_auc_score

    scores = [model["bias"] + sum(model["weights"].get(t, 0.0) for t in feature_tokens(doc(h))) for _, h in rows]
    labels = [label for label, _ in rows]
    report = {"roc_auc": round(float(roc_auc_score(labels, scores)), 4)}
    positives, negatives = sum(labels), len(labels) - sum(labels)
    for band in ("high", "elevated"):
        hit = [s >= model["thresholds"][band] for s in scores]
        tp = sum(h and y == 1 for h, y in zip(hit, labels))
        fp = sum(h and y == 0 for h, y in zip(hit, labels))
        report[band] = {"recall": round(tp / max(positives, 1), 4), "false_positive_rate": round(fp / max(negatives, 1), 4)}
    return report


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--test", required=True)
    ap.add_argument("--model", action="append", required=True)
    a = ap.parse_args()
    rows = []
    for line in Path(a.test).read_text(encoding="utf-8").splitlines():
        label, _, host = line.partition("\t")
        if host:
            rows.append((int(label), host))
    report = {"test_hosts": len(rows), "phishing": sum(l for l, _ in rows), "models": {}}
    for path in a.model:
        report["models"][Path(path).name] = evaluate(json.loads(Path(path).read_text(encoding="utf-8")), rows)
    print(json.dumps(report, indent=1))


if __name__ == "__main__":
    main()
