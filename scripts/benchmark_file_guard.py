#!/usr/bin/env python3
"""Repeatable, offline SATARK File Guard latency/allocation benchmark.

The benchmark scans only files explicitly placed under a caller-supplied corpus
root. It does not execute, unpack, upload or transmit samples. The output
contains file hashes and aggregate timings, not file contents.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import statistics
import time
import tracemalloc
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from file_guard.engine import MAX_FILE_BYTES, scan_path


def _percentile(values: list[float], percentile: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1, int((len(ordered) * percentile + 0.999999)) - 1))
    return ordered[index]


def _measure(path: Path, relative_name: str, repeats: int) -> dict[str, Any]:
    elapsed_ms: list[float] = []
    cpu_ms: list[float] = []
    peak_allocated_bytes: list[int] = []
    result = None

    for _ in range(repeats):
        tracemalloc.start()
        wall_start = time.perf_counter()
        cpu_start = time.process_time()
        try:
            result = scan_path(path, filename=relative_name)
        finally:
            cpu_ms.append((time.process_time() - cpu_start) * 1000)
            elapsed_ms.append((time.perf_counter() - wall_start) * 1000)
            _, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            peak_allocated_bytes.append(peak)

    assert result is not None
    size = path.stat().st_size
    return {
        "filename": relative_name,
        "size_bytes": size,
        "detected_type": result.detected_type,
        "verdict": result.verdict,
        "sha256": result.sha256,
        "repeats": repeats,
        "wall_ms_median": statistics.median(elapsed_ms),
        "wall_ms_p95": _percentile(elapsed_ms, 0.95),
        "cpu_ms_median": statistics.median(cpu_ms),
        "python_peak_allocated_bytes_max": max(peak_allocated_bytes),
    }


def benchmark(samples: Path, *, repeats: int = 3, max_files: int = 5000) -> dict[str, Any]:
    root = samples.resolve(strict=True)
    if not root.is_dir():
        raise ValueError("The sample root must be a directory.")
    if repeats < 1 or repeats > 20:
        raise ValueError("repeats must be between 1 and 20.")
    if max_files < 1 or max_files > 100_000:
        raise ValueError("max_files must be between 1 and 100000.")

    entries: list[Path] = []
    skipped: list[dict[str, str]] = []
    for candidate in sorted(root.rglob("*")):
        if candidate.is_symlink():
            skipped.append({"filename": candidate.relative_to(root).as_posix(), "reason": "symlink"})
            continue
        if not candidate.is_file():
            continue
        if len(entries) >= max_files:
            skipped.append({"filename": candidate.relative_to(root).as_posix(), "reason": "file_limit_reached"})
            break
        try:
            size = candidate.stat().st_size
        except OSError:
            skipped.append({"filename": candidate.relative_to(root).as_posix(), "reason": "stat_failed"})
            continue
        if size > MAX_FILE_BYTES:
            skipped.append({"filename": candidate.relative_to(root).as_posix(), "reason": "file_size_limit"})
            continue
        entries.append(candidate)

    files: list[dict[str, Any]] = []
    for path in entries:
        relative = path.relative_to(root).as_posix()
        try:
            files.append(_measure(path, relative, repeats))
        except (OSError, ValueError) as exc:
            skipped.append({"filename": relative, "reason": type(exc).__name__})

    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item in files:
        grouped[item["detected_type"]].append(item)

    by_type = {}
    for detected_type, items in sorted(grouped.items()):
        durations = [item["wall_ms_median"] for item in items]
        total_bytes = sum(item["size_bytes"] for item in items)
        total_seconds = sum(durations) / 1000
        by_type[detected_type] = {
            "files": len(items),
            "total_bytes": total_bytes,
            "median_file_wall_ms": statistics.median(durations),
            "p95_file_wall_ms": _percentile(durations, 0.95),
            "aggregate_mib_per_second": (
                total_bytes / (1024 * 1024) / total_seconds if total_seconds > 0 else None
            ),
            "max_python_peak_allocated_bytes": max(
                item["python_peak_allocated_bytes_max"] for item in items
            ),
        }

    return {
        "schema_version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "scanner_revision": os.getenv("GITHUB_SHA") or os.getenv("SATARK_SCANNER_REVISION") or "unknown",
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "machine": platform.machine(),
            "processor": platform.processor() or "unknown",
        },
        "method": {
            "repeats_per_file": repeats,
            "timing": "per-file repeated scan; median and nearest-rank p95",
            "memory": "tracemalloc peak Python allocations; not total process RSS",
            "network": "none",
            "execution_or_unpacking": "none",
            "max_file_bytes": MAX_FILE_BYTES,
        },
        "summary": {
            "files_scanned": len(files),
            "files_skipped": len(skipped),
            "total_bytes_scanned": sum(item["size_bytes"] for item in files),
        },
        "by_detected_type": by_type,
        "files": files,
        "skipped": skipped,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", type=Path, required=True, help="Directory containing a legally obtained benchmark corpus.")
    parser.add_argument("--repeats", type=int, default=3, help="Scans per file (1-20; default: 3).")
    parser.add_argument("--max-files", type=int, default=5000, help="Maximum number of files to scan.")
    parser.add_argument("--output-json", type=Path, required=True, help="Destination JSON report.")
    args = parser.parse_args()

    report = benchmark(args.samples, repeats=args.repeats, max_files=args.max_files)
    args.output_json.parent.mkdir(parents=True, exist_ok=True)
    args.output_json.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(report["summary"], sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
