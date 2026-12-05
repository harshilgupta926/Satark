#!/usr/bin/env python3
"""Stream a bounded, licence-filtered sample from Zitacron's Real vs AI Corpus.

The upstream corpus has 12.3M rows / ~1.8 TB. This script streams records and
stores only compact image-forensics features plus per-row source provenance.
It does not clone the full corpus or commit image binaries.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import random
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from ml.train_image_model import compute_features_from_pil

DATASET_ID = "Zitacron/real-vs-ai-corpus"
ALLOWED_LICENSES = {"cc-by-4.0", "apache-2.0", "mit"}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=Path("ml/.datasets/image_forensics_zitacron.csv"))
    ap.add_argument("--per-class", type=int, default=3000)
    ap.add_argument("--per-source-per-class", type=int, default=750)
    ap.add_argument("--max-scan", type=int, default=300000)
    ap.add_argument("--seed", type=int, default=20261206)
    args = ap.parse_args()
    if min(args.per_class, args.per_source_per_class, args.max_scan) < 1:
        raise SystemExit("Sampling limits must be positive integers")

    try:
        from datasets import load_dataset
    except ImportError as exc:
        raise SystemExit("Install image acquisition dependencies: pip install 'datasets[vision]' pillow") from exc

    stream = load_dataset(DATASET_ID, split="train", streaming=True)
    stream = stream.shuffle(seed=args.seed, buffer_size=50000)

    rows: list[dict] = []
    seen_hashes: set[str] = set()
    source_counts: Counter[tuple[str, int]] = Counter()
    class_counts = Counter()
    skipped = Counter()

    for index, item in enumerate(stream):
        if index >= args.max_scan:
            break
        try:
            label = int(item["label"])
            source = str(item["source_dataset"]).strip()
            license_id = str(item["source_license"]).strip().lower()
            if label not in (0, 1) or not source or license_id not in ALLOWED_LICENSES:
                skipped["invalid_or_unapproved_license"] += 1
                continue
            if class_counts[label] >= args.per_class:
                if class_counts[0] >= args.per_class and class_counts[1] >= args.per_class:
                    break
                continue
            if source_counts[(source, label)] >= args.per_source_per_class:
                skipped["source_quota"] += 1
                continue

            image = item["image"].convert("RGB")
            if image.width < 32 or image.height < 32:
                skipped["tiny_image"] += 1
                continue
            pixel_hash = hashlib.sha256(
                f"{image.width}x{image.height}:".encode("ascii") + image.tobytes()
            ).hexdigest()
            if pixel_hash in seen_hashes:
                skipped["duplicate_image"] += 1
                continue
            seen_hashes.add(pixel_hash)

            features = compute_features_from_pil(image)
            rows.append({
                **features,
                "label": label,
                "source_dataset": source,
                "source_license": license_id,
                "image_sha256": pixel_hash,
            })
            class_counts[label] += 1
            source_counts[(source, label)] += 1
        except Exception:
            skipped["decode_or_feature_error"] += 1

    if min(class_counts[0], class_counts[1]) < 100:
        raise SystemExit(
            f"Not enough balanced images after scanning {min(args.max_scan, index + 1)} rows: "
            f"{dict(class_counts)}. Increase --max-scan or inspect upstream availability."
        )

    args.out.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "width", "height", "ela_mean", "ela_std", "ela_high_ratio",
        "lap_mean", "lap_std", "flat_ratio", "sat_mean", "label",
        "source_dataset", "source_license", "image_sha256",
    ]
    with args.out.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    provenance = {
        "dataset": DATASET_ID,
        "dataset_url": "https://huggingface.co/datasets/Zitacron/real-vs-ai-corpus",
        "dataset_license": "CC BY 4.0",
        "upstream_row_license_allowlist": sorted(ALLOWED_LICENSES),
        "citation": "Real vs AI Corpus, Zitacron, 2026.",
        "label_mapping": {"0": "real", "1": "AI-generated"},
        "sampling": {
            "seed": args.seed,
            "max_scan": args.max_scan,
            "per_class_target": args.per_class,
            "per_source_per_class_cap": args.per_source_per_class,
            "class_counts": dict(class_counts),
            "source_counts": {f"{source}|{label}": count for (source, label), count in source_counts.items()},
            "skipped": dict(skipped),
        },
        "output_sha256": hashlib.sha256(args.out.read_bytes()).hexdigest(),
        "prepared_at_utc": datetime.now(timezone.utc).isoformat(),
        "note": "Feature-only cache; image binaries are not retained. Use source_dataset as the group ID for held-out evaluation.",
    }
    args.out.with_suffix(".provenance.json").write_text(
        json.dumps(provenance, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(json.dumps(provenance, indent=2))


if __name__ == "__main__":
    main()
