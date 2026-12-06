#!/usr/bin/env python3
"""Download and privacy-minimize the CC BY 4.0 Zenodo email corpus.

Downloads the 391 MB merged CSV to ml/.datasets/email/, verifies the Zenodo
MD5, writes a sanitized body/label CSV, then removes the raw archive by default.
No emails are sent, URLs are visited, or attachments are opened.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

RECORD = "https://zenodo.org/records/17314806"
DOWNLOAD_URL = "https://zenodo.org/records/17314806/files/Merged_Dataset.csv?download=1"
EXPECTED_MD5 = "a692ca69ffd7dbc9df991292035d29a9"
EXPECTED_BYTES = 391_000_000  # approximate display size; MD5 is authoritative
CITATION = (
    "Alhuzali, A., Alloqmani, A., Aljabri, M., & Alharbi, F. (2025). "
    "Phishing-Email-Detection-Dataset. Zenodo. https://doi.org/10.5281/zenodo.17314806"
)


def digest(path: Path, algorithm: str = "md5") -> str:
    h = hashlib.new(algorithm)
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def download(url: str, target: Path) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(target.suffix + ".part")
    request = urllib.request.Request(url, headers={"User-Agent": "SATARK-dataset-preparer/1.0"})
    with urllib.request.urlopen(request, timeout=60) as response, tmp.open("wb") as out:
        while True:
            chunk = response.read(1024 * 1024)
            if not chunk:
                break
            out.write(chunk)
    tmp.replace(target)


def sanitize(text: str) -> tuple[str, dict[str, int]]:
    counts = {"urls": 0, "emails": 0, "phones": 0, "ips": 0}
    def replace_url(_m):
        counts["urls"] += 1
        return " https://redacted.invalid "
    def replace_email(_m):
        counts["emails"] += 1
        return " redacted@example.invalid "
    def replace_ip(_m):
        counts["ips"] += 1
        return " [IP_REDACTED] "
    def replace_phone(m):
        digits = re.sub(r"\D", "", m.group(0))
        if len(digits) < 9:
            return m.group(0)
        counts["phones"] += 1
        return " [PHONE_REDACTED] "

    text = re.sub(r"https?://[^\s<>()\"']+|www\.[^\s<>()\"']+", replace_url, text, flags=re.I)
    text = re.sub(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", replace_email, text, flags=re.I)
    text = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", replace_ip, text)
    text = re.sub(r"(?<!\w)(?:\+?\d[\d\s().-]{7,}\d)(?!\w)", replace_phone, text)
    return re.sub(r"\s+", " ", text).strip(), counts


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", type=Path, default=Path("ml/.datasets/email"))
    ap.add_argument("--keep-raw", action="store_true", help="Keep the downloaded upstream CSV after conversion")
    args = ap.parse_args()
    args.out_dir.mkdir(parents=True, exist_ok=True)
    raw = args.out_dir / "Merged_Dataset.csv"
    output = args.out_dir / "email_zenodo_sanitized.csv"

    if not raw.exists():
        print(f"Downloading ~391 MB from {RECORD}")
        download(DOWNLOAD_URL, raw)
    actual_md5 = digest(raw)
    if actual_md5 != EXPECTED_MD5:
        raise SystemExit(f"MD5 mismatch: expected {EXPECTED_MD5}, got {actual_md5}; refusing to train")

    csv.field_size_limit(2**31 - 1)
    counts = {"rows_read": 0, "rows_written": 0, "duplicates_removed": 0,
              "invalid_labels": 0, "short_rows": 0, "urls": 0, "emails": 0, "phones": 0, "ips": 0}
    seen: set[str] = set()
    with raw.open("r", encoding="utf-8", errors="replace", newline="") as src, \
         output.open("w", encoding="utf-8", newline="") as dst:
        reader = csv.DictReader(src)
        fields = {str(x).strip().lower(): x for x in (reader.fieldnames or [])}
        body_col = fields.get("body")
        label_col = fields.get("label")
        if not body_col or not label_col:
            raise SystemExit(f"Unexpected Zenodo CSV schema: {reader.fieldnames}")
        writer = csv.DictWriter(dst, fieldnames=["body", "label"])
        writer.writeheader()
        for row in reader:
            counts["rows_read"] += 1
            label = str(row.get(label_col, "")).strip()
            if label not in ("0", "1"):
                counts["invalid_labels"] += 1
                continue
            body, redactions = sanitize(str(row.get(body_col, "") or "")[:12000])
            if len(body) < 30:
                counts["short_rows"] += 1
                continue
            key = hashlib.sha256(re.sub(r"\s+", " ", body.lower()).encode("utf-8")).hexdigest()
            if key in seen:
                counts["duplicates_removed"] += 1
                continue
            seen.add(key)
            writer.writerow({"body": body[:3000], "label": label})
            counts["rows_written"] += 1
            for k, v in redactions.items():
                counts[k] += v

    manifest = {
        "source": RECORD,
        "download": DOWNLOAD_URL,
        "license": "CC BY 4.0",
        "citation": CITATION,
        "upstream_md5": actual_md5,
        "upstream_bytes": raw.stat().st_size,
        "output_sha256": digest(output, "sha256"),
        "output_bytes": output.stat().st_size,
        "prepared_at_utc": datetime.now(timezone.utc).isoformat(),
        "privacy_minimization": "URLs, email addresses, phone-like strings and IPv4 addresses are redacted before output.",
        "counts": counts,
    }
    (args.out_dir / "provenance.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    if not args.keep_raw:
        raw.unlink()
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
