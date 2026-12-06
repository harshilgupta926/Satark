#!/usr/bin/env python3
"""Fetch PhishTank's verified-online feed and retain hostnames only.

Requires a user-owned PhishTank application key in PHISHTANK_APP_KEY.
Never stores raw active URLs and never visits any URL from the feed.
Provider terms and access limits apply; do not redistribute without checking them.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from ml.datasets.prepare_uci import hostname

FEED = "https://data.phishtank.com/data/{key}/online-valid.csv"


def main() -> None:
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", type=Path, default=Path("ml/.datasets/phishtank"))
    args = ap.parse_args()

    key = os.environ.get("PHISHTANK_APP_KEY", "").strip()
    if not key:
        raise SystemExit("Set PHISHTANK_APP_KEY using your own PhishTank application key.")
    request = urllib.request.Request(
        FEED.format(key=key),
        headers={"User-Agent": "SATARK-Dataset-Acquisition/1.0 (+https://github.com/kaustubhdua/Satark)"},
    )
    args.out_dir.mkdir(parents=True, exist_ok=True)
    hosts: set[str] = set()
    rows_seen = 0
    skipped = 0
    with urllib.request.urlopen(request, timeout=60) as response:
        reader = csv.DictReader(io.TextIOWrapper(response, encoding="utf-8", errors="replace"))
        required = {"url", "verified", "online"}
        if not required.issubset({str(x).strip().lower() for x in (reader.fieldnames or [])}):
            raise SystemExit(f"Unexpected PhishTank feed schema: {reader.fieldnames}")
        fields = {str(x).strip().lower(): x for x in reader.fieldnames or []}
        for row in reader:
            rows_seen += 1
            if str(row.get(fields["verified"], "")).lower() != "yes" or str(row.get(fields["online"], "")).lower() != "yes":
                skipped += 1
                continue
            host = hostname(row.get(fields["url"], ""))
            if not host:
                skipped += 1
                continue
            hosts.add(host)

    output = args.out_dir / "phishtank_phishing_hosts.txt"
    output.write_text("".join(host + "\n" for host in sorted(hosts)), encoding="utf-8")
    sha = hashlib.sha256(output.read_bytes()).hexdigest()
    manifest = {
        "source": "PhishTank verified-online feed",
        "provider_documentation": "https://phishtank.org/developer_info.php",
        "license": "Provider terms; review before redistribution",
        "downloaded_at_utc": datetime.now(timezone.utc).isoformat(),
        "raw_url_values_retained": False,
        "rows_seen": rows_seen,
        "unique_hosts": len(hosts),
        "skipped_rows": skipped,
        "output_sha256": sha,
        "note": "Only hostnames are retained; the active URL feed is not stored or visited. Keep this derived feed local unless provider terms explicitly permit redistribution.",
    }
    (args.out_dir / "provenance.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
