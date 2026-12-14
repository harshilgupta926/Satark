#!/usr/bin/env python3
"""How often a URL-host model flags popular domains, by popularity rank.

Input is either the Majestic Million CSV (CC BY 3.0, downloads.majestic.com) or the
"rank<TAB>host" hold-out written by train_url_model.py --extra-benign, whose
registered domains no candidate trained on. Popular is not the same as safe, so
this estimates false alarms on ordinary sites; it is not an accuracy figure.

  python -m ml.evaluate_url_false_alarms --hosts ml/candidates/url-popular-holdout.txt \
      --model ml/models/url-host-v6.json --model ml/candidates/url-host-candidate.json
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
from pathlib import Path

if __package__:
    from .train_url_model import doc, feature_tokens, host_of
else:  # pragma: no cover - script use
    from train_url_model import doc, feature_tokens, host_of

ROOT = Path(__file__).resolve().parents[1]
BUCKETS = ((1, 1_000), (1_001, 10_000), (10_001, 100_000), (100_001, 1_000_000))


def ranked_hosts(path: Path):
    with path.open(encoding="utf-8", newline="") as handle:
        if path.suffix.lower() == ".csv":
            for row in csv.DictReader(handle):
                yield int(row["GlobalRank"]), row["Domain"]
        else:
            for line in handle:
                rank, _, host = line.rstrip("\n").partition("\t")
                if host:
                    yield int(rank), host


def evaluate(model: dict, hosts: list[tuple[int, str]]) -> dict:
    stats = {f"{lo}-{hi}": {"scored": 0, "elevated_or_high": 0, "high": 0, "examples_high": []} for lo, hi in BUCKETS}
    for rank, raw in hosts:
        bucket = next((f"{lo}-{hi}" for lo, hi in BUCKETS if lo <= rank <= hi), None)
        host = host_of(raw)
        if not bucket or not host:
            continue
        score = model["bias"] + sum(model["weights"].get(t, 0.0) for t in feature_tokens(doc(host)))
        entry = stats[bucket]
        entry["scored"] += 1
        if score >= model["thresholds"]["elevated"]:
            entry["elevated_or_high"] += 1
        if score >= model["thresholds"]["high"]:
            entry["high"] += 1
            if len(entry["examples_high"]) < 8:
                entry["examples_high"].append(host)
    for entry in stats.values():
        entry["high_rate"] = round(entry["high"] / max(entry["scored"], 1), 4)
        entry["elevated_or_high_rate"] = round(entry["elevated_or_high"] / max(entry["scored"], 1), 4)
    return stats


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--hosts", required=True, help="Majestic CSV or rank<TAB>host hold-out")
    ap.add_argument("--model", action="append", help="Model JSON; repeat to compare (default: production)")
    a = ap.parse_args()
    path = Path(a.hosts)
    hosts = list(ranked_hosts(path))
    report = {"hosts_file": path.name, "hosts_sha256": hashlib.sha256(path.read_bytes()).hexdigest(), "models": {}}
    for model_path in a.model or [str(ROOT / "ml/models/url-host-v6.json")]:
        model = json.loads(Path(model_path).read_text(encoding="utf-8"))
        report["models"][Path(model_path).name] = evaluate(model, hosts)
    print(json.dumps(report, indent=1))


if __name__ == "__main__":
    main()
