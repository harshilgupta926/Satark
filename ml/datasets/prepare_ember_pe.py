#!/usr/bin/env python3
"""Turn EMBER2024 Win32/Win64 feature records into the static PE feature matrix used by ml/train_pe_model.py.

EMBER2024 (Apache-2.0) ships JSON-lines *feature records*, not executables; nothing here downloads or opens a
binary. Fetch the pinned archives first, each into its own new directory, for example:

    python scripts/download_ember2024.py --output-dir ml/.datasets/ember-win64-test --split test --file-type Win64 \
        --max-download-gb 2 --max-extracted-gb 15

then:

    python -I ml/datasets/prepare_ember_pe.py --input-dir ml/.datasets/ember-win64-test \
        --input-dir ml/.datasets/ember-win32-test --out ml/.datasets/ember-pe-features.npz \
        --provenance ml/datasets/provenance/ember2024-pe-static.json

Only records with a benign (0) or malicious (1) label, ``general.is_pe == 1`` and a PE32/PE32+ optional-header
magic are kept (the browser scores only such files). Each record's week comes from its JSON-lines file name, which
EMBER2024 names by collection week. Duplicate SHA-256 values are dropped (first occurrence kept). Requires numpy.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ml import pe_features  # noqa: E402

DATE = re.compile(r"(\d{4}-\d{2}-\d{2})")
LICENSE = "Apache-2.0"
CITATION = ("Joyce, R. J., Miller, G., Roth, P., Zak, R., Zaresky-Williams, E., Anderson, H., Raff, E. and Holt, J. "
            "EMBER2024 - A Benchmark Dataset for Holistic Evaluation of Malware Classifiers. KDD 2025. "
            "arXiv:2506.05074")


def week_of(path: Path) -> str:
    match = DATE.search(path.name)
    if not match:
        raise ValueError(f"cannot read the collection week from file name {path.name}")
    return match.group(1)


def _read_file(path_text: str) -> dict:
    """Vectorize one JSON-lines file into a float32 matrix (converted in chunks to bound memory)."""
    import numpy as np

    path = Path(path_text)
    chunks, rows, labels, hashes = [], [], [], []
    skipped = {"unlabelled": 0, "not_pe": 0, "no_pe32_magic": 0, "bad_record": 0}
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                skipped["bad_record"] += 1
                continue
            label = record.get("label")
            if label not in (0, 1):
                skipped["unlabelled"] += 1
                continue
            if (record.get("general") or {}).get("is_pe") != 1 or not record.get("header"):
                skipped["not_pe"] += 1
                continue
            if record["header"].get("optional", {}).get("magic") not in (0x10B, 0x20B):
                skipped["no_pe32_magic"] += 1
                continue
            try:
                rows.append(pe_features.vectorize(record, as_float32=False))
            except (KeyError, TypeError, ValueError):
                skipped["bad_record"] += 1
                continue
            labels.append(label)
            hashes.append(record.get("sha256", ""))
            if len(rows) >= 2000:
                chunks.append(np.asarray(rows, dtype=np.float64).astype(np.float32))
                rows = []
    if rows or not chunks:
        chunks.append(np.asarray(rows, dtype=np.float64).astype(np.float32).reshape(len(rows), pe_features.FEATURE_DIM))
    return {"file": path.name, "week": week_of(path), "rows": np.concatenate(chunks), "labels": labels, "hashes": hashes,
            "skipped": skipped}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main(argv=None) -> int:
    import numpy as np

    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--input-dir", type=Path, action="append", required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--provenance", type=Path, required=True)
    parser.add_argument("--workers", type=int, default=4)
    args = parser.parse_args(argv)

    files, manifests = [], []
    for directory in args.input_dir:
        files += sorted(p for p in directory.rglob("*.jsonl") if p.is_file() and not p.is_symlink())
        for manifest_path in sorted(directory.glob("ember2024_download_*.json")):
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifests.append({key: manifest.get(key) for key in (
                "dataset", "upstream", "dataset_mirror", "dataset_revision", "dataset_license", "split", "file_type",
                "archives")})
    if not files:
        parser.error("no .jsonl files found in the input directories")

    started = time.time()
    with ProcessPoolExecutor(max_workers=max(1, args.workers)) as pool:
        parts = list(pool.map(_read_file, [str(p) for p in files]))

    seen: set[str] = set()
    keep_rows, labels, weeks, kept_hashes = [], [], [], []
    per_file, duplicates = [], 0
    skipped_total = {"unlabelled": 0, "not_pe": 0, "no_pe32_magic": 0, "bad_record": 0}
    for part in parts:
        kept = {0: 0, 1: 0}
        mask = np.zeros(len(part["labels"]), dtype=bool)
        for index, (label, digest) in enumerate(zip(part["labels"], part["hashes"])):
            if digest and digest in seen:
                duplicates += 1
                continue
            seen.add(digest)
            mask[index] = True
            labels.append(label)
            weeks.append(part["week"])
            kept_hashes.append(digest)
            kept[label] += 1
        keep_rows.append(part["rows"][mask])
        for key, value in part["skipped"].items():
            skipped_total[key] += value
        per_file.append({"file": part["file"], "week": part["week"], "benign": kept[0], "malicious": kept[1],
                         "skipped": part["skipped"]})

    x = np.concatenate(keep_rows)
    y = np.asarray(labels, dtype=np.int8)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(args.out, x=x, y=y, week=np.asarray(weeks), sha256=np.asarray(kept_hashes),
                        feature_names=np.asarray(pe_features.FEATURE_NAMES))
    week_counts: dict[str, dict[str, int]] = {}
    for week, label in zip(weeks, labels):
        entry = week_counts.setdefault(week, {"benign": 0, "malicious": 0})
        entry["benign" if label == 0 else "malicious"] += 1
    provenance = {
        "dataset": "EMBER2024 (thrember feature version 3) Win32/Win64 feature records",
        "license": LICENSE,
        "citation": CITATION,
        "upstream": "https://github.com/FutureComputing4AI/EMBER2024",
        "dataset_mirror": "https://huggingface.co/datasets/joyce8/EMBER2024",
        "download_manifests": manifests,
        "content_policy": "Feature records only; no executable or malware sample is downloaded, stored or redistributed.",
        "label_mapping": {"0": "benign", "1": "malicious", "-1 or missing": "skipped (unlabelled)"},
        "filters": "label in {0,1}; general.is_pe == 1; optional-header magic 0x10b or 0x20b; first SHA-256 kept",
        "feature_groups": ["general (size, entropy, start_bytes)", "histogram", "byteentropy", "strings",
                           "header (without coff.timestamp)", "datadirectories (without relocation flags)"],
        "feature_dim": pe_features.FEATURE_DIM,
        "files": per_file,
        "weeks": dict(sorted(week_counts.items())),
        "records_kept": len(labels),
        "benign": int((y == 0).sum()),
        "malicious": int((y == 1).sum()),
        "duplicate_sha256_removed": duplicates,
        "skipped": skipped_total,
        "output": {"file": args.out.name, "sha256": sha256_file(args.out), "bytes": args.out.stat().st_size},
        "prepared_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "elapsed_seconds": round(time.time() - started, 1),
    }
    args.provenance.parent.mkdir(parents=True, exist_ok=True)
    args.provenance.write_text(json.dumps(provenance, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps({key: provenance[key] for key in ("records_kept", "benign", "malicious", "weeks", "skipped")},
                     indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
