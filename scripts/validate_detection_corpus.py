#!/usr/bin/env python3
"""Validate provenance, split metadata and SHA-256 for a local evaluation corpus.

The manifest is a research/release evidence contract. This tool does not fetch,
execute, unpack, extract or transmit samples. It rejects symlinks, traversal,
duplicate sample hashes and files that differ from their recorded digest.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

LABELS = {"benign", "malicious"}
SPLITS = {"time_holdout", "family_holdout", "external_holdout"}


def _https(value: object, field: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field} must be an HTTPS URL.")
    parsed = urlsplit(value)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError(f"{field} must be an HTTPS URL without embedded credentials.")
    return value


def _timestamp(value: object, field: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field} must be an ISO-8601 timestamp with timezone.")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise ValueError(f"{field} must be an ISO-8601 timestamp with timezone.") from None
    if parsed.tzinfo is None:
        raise ValueError(f"{field} must include a timezone.")
    return value


def _safe_file(root: Path, relative: object) -> Path:
    if not isinstance(relative, str) or not relative or "\\" in relative or "\x00" in relative:
        raise ValueError("Sample paths must be non-empty relative POSIX paths.")
    path = Path(relative)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
        raise ValueError("Sample paths must not be absolute or contain traversal segments.")
    cursor = root
    for part in path.parts:
        cursor = cursor / part
        if cursor.is_symlink():
            raise ValueError("Sample paths must not traverse symbolic links.")
    resolved = cursor.resolve(strict=True)
    if not resolved.is_relative_to(root) or not resolved.is_file():
        raise ValueError("Every sample must resolve to a regular file inside the corpus root.")
    return resolved


def validate_manifest(corpus_root: Path, manifest_path: Path, *, max_sample_bytes: int = 64 * 1024 * 1024) -> dict:
    root = corpus_root.resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Corpus root must be a directory.")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(manifest, dict) or manifest.get("schema_version") != 1:
        raise ValueError("Manifest schema_version must be 1.")

    for field in ("dataset_name", "dataset_version", "license_or_terms", "labeling_method", "labeler"):
        if not isinstance(manifest.get(field), str) or not manifest[field].strip():
            raise ValueError(f"{field} is required.")
    _https(manifest.get("source_url"), "source_url")
    _https(manifest.get("terms_url"), "terms_url")
    _timestamp(manifest.get("acquisition_date"), "acquisition_date")
    if manifest.get("split_method") not in SPLITS:
        raise ValueError(f"split_method must be one of: {', '.join(sorted(SPLITS))}.")
    if manifest.get("training_overlap_reviewed") is not True:
        raise ValueError("training_overlap_reviewed must be true before evaluation.")
    if manifest.get("independent_labels") is not True:
        raise ValueError("independent_labels must be true; synthetic fixtures are not independent evaluation.")
    samples = manifest.get("samples")
    if not isinstance(samples, list) or not samples:
        raise ValueError("Manifest must include a non-empty samples array.")

    seen_paths: set[str] = set()
    seen_hashes: set[str] = set()
    labels: Counter[str] = Counter()
    types: Counter[str] = Counter()
    total_bytes = 0
    for index, sample in enumerate(samples, 1):
        if not isinstance(sample, dict):
            raise ValueError(f"Sample {index} must be an object.")
        relative = sample.get("path")
        label = sample.get("label")
        digest = sample.get("sha256")
        file_type = sample.get("file_type")
        if label not in LABELS:
            raise ValueError(f"Sample {index} has an invalid label.")
        if not isinstance(file_type, str) or not file_type.strip():
            raise ValueError(f"Sample {index} requires file_type.")
        if not isinstance(digest, str) or len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest):
            raise ValueError(f"Sample {index} requires a lowercase SHA-256.")
        if relative in seen_paths or digest in seen_hashes:
            raise ValueError(f"Sample {index} duplicates a path or content hash.")
        path = _safe_file(root, relative)
        size = path.stat().st_size
        if size > max_sample_bytes:
            raise ValueError(f"Sample {index} exceeds the configured maximum size.")
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        if actual != digest:
            raise ValueError(f"Sample {index} SHA-256 mismatch.")
        seen_paths.add(relative)
        seen_hashes.add(digest)
        labels[label] += 1
        types[file_type] += 1
        total_bytes += size

    if not labels["benign"] or not labels["malicious"]:
        raise ValueError("Evaluation corpus must contain both benign and malicious samples.")
    manifest_digest = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
    return {
        "schema_version": 1,
        "result": "PASS_PROVENANCE_AND_INTEGRITY_ONLY",
        "dataset_name": manifest["dataset_name"],
        "dataset_version": manifest["dataset_version"],
        "manifest_sha256": manifest_digest,
        "sample_count": len(samples),
        "label_counts": dict(sorted(labels.items())),
        "file_type_counts": dict(sorted(types.items())),
        "total_sample_bytes": total_bytes,
        "split_method": manifest["split_method"],
        "training_overlap_reviewed": True,
        "independent_labels": True,
        "limitations": [
            "This validates manifest metadata and local file hashes only.",
            "It does not certify dataset licensing, label correctness, representativeness or malware detection quality.",
            "Have a reviewer verify source terms and dataset provenance before redistributing or using samples.",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--output-json", type=Path, required=True)
    args = parser.parse_args(argv)
    report = validate_manifest(args.samples, args.manifest)
    args.output_json.parent.mkdir(parents=True, exist_ok=True)
    args.output_json.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({key: report[key] for key in ("result", "sample_count", "label_counts", "manifest_sha256")}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
