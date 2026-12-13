#!/usr/bin/env python3
"""Build the email-v3 candidate training set.

v2's licensed corpus (SpamAssassin, darkknight25, LLMGen) plus two parts of the CC BY 4.0
"Phishing Email Curated Datasets" (Zenodo 10.5281/zenodo.8339691): CEAS_08 (legitimate
and spam) and Nigerian_Fraud (advance-fee scams).

Nazario (phishing) and Enron (legitimate and spam) are kept out entirely so both v2 and
the candidate can be compared on mail neither has seen. Any training email whose
normalised text also appears in those two sources is dropped.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
from collections import Counter
from pathlib import Path

LICENSE = "CC BY 4.0 (Champa, Rabbi & Zibran, Zenodo 10.5281/zenodo.8339691)"


def key(subject: str, body: str) -> str:
    return hashlib.sha256(re.sub(r"\s+", " ", f"{subject}\n{body}").strip().lower().encode("utf-8", "replace")).hexdigest()


def read_curated(path: Path):
    csv.field_size_limit(2**31 - 1)
    with path.open(encoding="utf-8", errors="replace", newline="") as handle:
        for row in csv.DictReader(handle):
            label = str(row.get("label", "")).strip()
            if label in ("0", "1"):
                yield row.get("sender") or "", row.get("subject") or "", row.get("body") or "", int(label)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--licensed", default="ml/.datasets/email_licensed_merged.csv")
    parser.add_argument("--curated-dir", default="ml/.datasets/zenodo_email")
    parser.add_argument("--out", default="ml/.datasets/email_v3_train.csv")
    parser.add_argument("--ceas-per-label", type=int, default=8000)
    parser.add_argument("--ceas-labels", default="0", help="CEAS_08 labels to include: 0 (legitimate), 1 (spam) or 0,1")
    args = parser.parse_args()

    held_out = set()
    for name in ("Nazario.csv", "Enron.csv"):
        for _, subject, body, _ in read_curated(Path(args.curated_dir) / name):
            held_out.add(key(subject, body))

    seen: set[str] = set()
    rows: list[dict] = []
    counts: Counter = Counter()

    def add(sender, subject, body, label, source, licence):
        digest = key(subject, body)
        if digest in seen or digest in held_out or len(f"{subject}\n{body}".strip()) < 20:
            return
        seen.add(digest)
        rows.append({"sender": sender[:200], "subject": subject[:300], "body": body[:12000],
                     "label": label, "source": source, "license": licence})
        counts[f"{source}:{label}"] += 1

    csv.field_size_limit(2**31 - 1)
    with Path(args.licensed).open(encoding="utf-8", errors="replace", newline="") as handle:
        for row in csv.DictReader(handle):
            add(row["sender"], row["subject"], row["body"], int(row["label"]), row["source"], row["license"])

    ceas = Counter()
    ceas_labels = {int(item) for item in args.ceas_labels.split(",")}
    for sender, subject, body, label in read_curated(Path(args.curated_dir) / "CEAS_08.csv"):
        if label not in ceas_labels or ceas[label] >= args.ceas_per_label:
            continue
        before = len(rows)
        add(sender, subject, body, label, "zenodo_CEAS_08", LICENSE)
        ceas[label] += len(rows) - before
    for sender, subject, body, label in read_curated(Path(args.curated_dir) / "Nigerian_Fraud.csv"):
        add(sender, subject, body, label, "zenodo_Nigerian_Fraud", LICENSE)

    out = Path(args.out)
    with out.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=["sender", "subject", "body", "label", "source", "license"])
        writer.writeheader()
        writer.writerows(rows)
    provenance = {"rows": len(rows), "counts_by_source_and_label": dict(sorted(counts.items())),
                  "excluded_for_external_test": ["Nazario.csv", "Enron.csv"],
                  "dropped_because_text_appears_in_test_sources": "by normalised subject+body SHA-256"}
    out.with_suffix(".provenance.json").write_text(json.dumps(provenance, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(provenance, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
