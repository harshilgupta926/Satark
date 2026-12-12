#!/usr/bin/env python3
"""False-alarm rate of the production URL-host model on popular domains.

Uses the Majestic Million list (CC BY 3.0, downloads.majestic.com). Popular is not
the same as safe, and some of these domains may also appear in the model's own
benign training data, so this is an estimate of false alarms on ordinary sites,
not an accuracy figure.

  python ml/evaluate_url_false_alarms.py --majestic ml/.datasets/majestic/majestic_million.csv
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
from pathlib import Path

if __package__:
    from .inference import score_host
else:  # pragma: no cover - script use
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from ml.inference import score_host

BUCKETS = ((1, 1_000), (1_001, 10_000), (10_001, 100_000), (100_001, 1_000_000))


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--majestic", required=True)
    a = ap.parse_args()
    path = Path(a.majestic)
    stats = {f"{lo}-{hi}": {"scored": 0, "elevated": 0, "high": 0, "examples_high": []} for lo, hi in BUCKETS}
    with path.open(encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle):
            rank = int(row["GlobalRank"])
            bucket = next((f"{lo}-{hi}" for lo, hi in BUCKETS if lo <= rank <= hi), None)
            result = score_host(row["Domain"]) if bucket else None
            if result is None:
                continue
            entry = stats[bucket]
            entry["scored"] += 1
            if result["band"] in ("elevated", "high"):
                entry["elevated"] += 1
            if result["band"] == "high":
                entry["high"] += 1
                if len(entry["examples_high"]) < 8:
                    entry["examples_high"].append(row["Domain"])
    for entry in stats.values():
        entry["false_alarm_rate_high"] = round(entry["high"] / max(entry["scored"], 1), 4)
        entry["false_alarm_rate_elevated_or_high"] = round(entry["elevated"] / max(entry["scored"], 1), 4)
    report = {"source": "Majestic Million (CC BY 3.0)", "file_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
              "by_rank": stats}
    print(json.dumps(report, indent=1))


if __name__ == "__main__":
    main()
