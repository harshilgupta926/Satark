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
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import io
import warnings

import numpy as np
from PIL import Image

from ml.datasets.image_safety import MAX_IMAGE_PIXELS, safe_image_dimensions

DATASET_ID = "Zitacron/real-vs-ai-corpus"
ALLOWED_LICENSES = {"cc-by-4.0", "apache-2.0", "mit"}


def compute_features_from_pil(img) -> dict[str, float]:
    width, height = img.size
    rgb = img.convert("RGB").resize((128, 128), Image.Resampling.BILINEAR)
    arr = np.asarray(rgb, dtype=np.float32)
    buffer = io.BytesIO()
    rgb.save(buffer, format="JPEG", quality=90)
    buffer.seek(0)
    recompressed = np.asarray(Image.open(buffer).convert("RGB"), dtype=np.float32)
    diff = np.abs(arr - recompressed)
    ela_mean, ela_std = float(diff.mean()), float(diff.std())
    ela_high_ratio = float((diff.mean(axis=2) > 12.0).mean())
    luminance = 0.299 * arr[:, :, 0] + 0.587 * arr[:, :, 1] + 0.114 * arr[:, :, 2]
    center = luminance[1:-1, 1:-1]
    lap = np.abs(4.0 * center - luminance[:-2, 1:-1] - luminance[2:, 1:-1]
                 - luminance[1:-1, :-2] - luminance[1:-1, 2:])
    cmax, cmin = arr.max(axis=2), arr.min(axis=2)
    saturation = np.where(cmax > 0, (cmax - cmin) / np.maximum(cmax, 1.0), 0.0)
    dx = np.abs(luminance[:, 1:] - luminance[:, :-1])
    return {
        "width": float(width), "height": float(height),
        "ela_mean": ela_mean, "ela_std": ela_std, "ela_high_ratio": ela_high_ratio,
        "lap_mean": float(lap.mean()), "lap_std": float(lap.std()),
        "flat_ratio": float((dx < 2.0).mean()), "sat_mean": float(saturation.mean()),
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=Path("ml/.datasets/image_forensics_zitacron.csv"))
    ap.add_argument("--per-class", type=int, default=5000)
    ap.add_argument("--per-source-per-class", type=int, default=1000)
    ap.add_argument("--max-scan", type=int, default=500000)
    ap.add_argument("--seed", type=int, default=20261206)
    args = ap.parse_args()
    if min(args.per_class, args.per_source_per_class, args.max_scan) < 1:
        raise SystemExit("Sampling limits must be positive integers")

    try:
        from datasets import load_dataset
    except ImportError as exc:
        raise SystemExit("Install image acquisition dependencies: pip install 'datasets[vision]' pillow") from exc

    # Treat oversized image decode warnings as errors before touching untrusted corpus records.
    Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS
    warnings.simplefilter("error", Image.DecompressionBombWarning)
    stream = load_dataset(DATASET_ID, split="train", streaming=True)
    stream = stream.shuffle(seed=args.seed, buffer_size=5000)

    rows: list[dict] = []
    seen_hashes: set[str] = set()
    source_counts: Counter[tuple[str, int]] = Counter()
    source_license_counts: Counter[tuple[str, str]] = Counter()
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

            source_image = item["image"]
            if not safe_image_dimensions(*source_image.size):
                skipped["unsafe_image_dimensions"] += 1
                continue
            image = source_image.convert("RGB")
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
            source_license_counts[(source, license_id)] += 1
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
            "source_license_counts": {f"{source}|{license_id}": count for (source, license_id), count in source_license_counts.items()},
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
