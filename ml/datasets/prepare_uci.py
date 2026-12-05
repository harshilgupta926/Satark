#!/usr/bin/env python3
"""Prepare official UCI PhiUSIIL URL and SMS corpora for SATARK trainers.

Raw datasets and generated files stay in ml/.datasets/ (ignored by Git).
Requires: pip install ucimlrepo pandas
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def hostname(raw: object) -> str | None:
    value = str(raw or "").strip()
    if not value:
        return None
    candidate = value if "://" in value else "http://" + value
    try:
        host = (urlsplit(candidate).hostname or "").lower().strip(".")
    except ValueError:
        return None
    if not host or len(host) > 253 or not re.fullmatch(r"[a-z0-9.-]+", host):
        return None
    if "." not in host and not re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        return None
    return host.removeprefix("www.")


def write_lines(path: Path, values: set[str]) -> None:
    path.write_text("".join(value + "\n" for value in sorted(values)), encoding="utf-8")


def prepare(out_dir: Path) -> dict:
    try:
        from ucimlrepo import fetch_ucirepo
    except ImportError as exc:
        raise SystemExit("Install acquisition dependencies: python -m pip install ucimlrepo pandas") from exc

    out_dir.mkdir(parents=True, exist_ok=True)
    provenance: dict = {
        "prepared_at_utc": datetime.now(timezone.utc).isoformat(),
        "policy": "Only normalized derived files are written locally; upstream data is fetched through ucimlrepo.",
        "sources": {},
        "outputs": {},
    }

    # PhiUSIIL: official UCI dataset 967. Original labels: 0 phishing, 1 legitimate.
    phishing = fetch_ucirepo(id=967)
    features = phishing.data.features
    targets = phishing.data.targets
    url_col = next((c for c in features.columns if str(c).strip().lower() == "url"), None)
    if url_col is None:
        raise ValueError(f"UCI dataset 967 has no URL column; found {list(features.columns)}")
    label_col = next((c for c in targets.columns if str(c).strip().lower() == "label"), targets.columns[0])
    phish_hosts: set[str] = set()
    benign_hosts: set[str] = set()
    invalid_urls = 0
    for raw_url, raw_label in zip(features[url_col], targets[label_col]):
        host = hostname(raw_url)
        if host is None:
            invalid_urls += 1
            continue
        label = str(raw_label).strip()
        if label in ("0", "0.0"):
            phish_hosts.add(host)
        elif label in ("1", "1.0"):
            benign_hosts.add(host)
    overlap = phish_hosts & benign_hosts
    phish_hosts -= overlap
    benign_hosts -= overlap

    phish_path = out_dir / "phiusiil_phishing_hosts.txt"
    benign_path = out_dir / "phiusiil_benign_hosts.txt"
    write_lines(phish_path, phish_hosts)
    write_lines(benign_path, benign_hosts)
    provenance["sources"]["uci_phiusiil_967"] = {
        "url": "https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset",
        "doi": "10.17632/shwpxscxy2.1",
        "license": "CC BY 4.0",
        "original_label_mapping": {"0": "phishing", "1": "legitimate"},
        "unique_phishing_hosts": len(phish_hosts),
        "unique_benign_hosts": len(benign_hosts),
        "ambiguous_hosts_removed": len(overlap),
        "invalid_urls_removed": invalid_urls,
        "note": "Multiple URLs on one host collapse to one hostname; path-level signals are discarded.",
    }

    # SMS Spam Collection: official UCI dataset 228.
    sms = fetch_ucirepo(id=228)
    sms_features = sms.data.features
    sms_targets = sms.data.targets
    message_col = sms_features.columns[0]
    category_col = sms_targets.columns[0]
    seen: set[str] = set()
    messages: list[tuple[str, str]] = []
    for raw_message, raw_label in zip(sms_features[message_col], sms_targets[category_col]):
        message = str(raw_message or "").replace("\r", " ").replace("\n", " ").strip()
        label = str(raw_label or "").strip().lower()
        if not message or label not in ("ham", "spam"):
            continue
        key = re.sub(r"\s+", " ", message.lower())
        if key in seen:
            continue
        seen.add(key)
        messages.append((label, message))
    sms_path = out_dir / "uci_sms.tsv"
    sms_path.write_text("".join(f"{label}\t{message}\n" for label, message in messages), encoding="utf-8")
    provenance["sources"]["uci_sms_spam_228"] = {
        "url": "https://archive.ics.uci.edu/dataset/228/sms+spam+collection",
        "doi": "10.24432/C5CC84",
        "license": "CC BY 4.0",
        "label_mapping": {"ham": "legitimate", "spam": "spam"},
        "unique_messages": len(messages),
        "note": "Historical SMS benchmark; not representative of modern targeted smishing or multilingual fraud.",
    }

    for path in (phish_path, benign_path, sms_path):
        provenance["outputs"][path.name] = {
            "bytes": path.stat().st_size,
            "sha256": sha256(path),
        }
    (out_dir / "provenance.json").write_text(
        json.dumps(provenance, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return provenance


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out-dir", type=Path, default=Path("ml/.datasets/uci"))
    args = parser.parse_args()
    print(json.dumps(prepare(args.out_dir), indent=2))


if __name__ == "__main__":
    main()
