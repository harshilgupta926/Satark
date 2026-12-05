#!/usr/bin/env python3
"""Train candidate artifacts from reviewed SATARK datasets.

Never overwrites the shipped model files. Large downloads and generated caches
remain under ml/.datasets/ (gitignored). Install:
  pip install numpy scikit-learn ucimlrepo
  pip install 'datasets[vision]' pillow
"""
from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def run(*args: str) -> None:
    print("\n$", " ".join(args), flush=True)
    subprocess.run(args, cwd=ROOT, check=True)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--skip-email", action="store_true")
    ap.add_argument("--skip-image", action="store_true")
    args = ap.parse_args()
    py = sys.executable

    run(py, "ml/datasets/prepare_uci.py", "--out-dir", "ml/.datasets/uci")
    run(py, "ml/train_url_model.py",
        "--phish", "ml/.datasets/uci/phiusiil_phishing_hosts.txt",
        "--benign", "ml/.datasets/uci/phiusiil_benign_hosts.txt",
        "--out", "ml/models/url-host-v2-candidate.json",
        "--phish-source", "UCI PhiUSIIL (ID 967), CC BY 4.0; original label 0 = phishing",
        "--benign-source", "UCI PhiUSIIL (ID 967), CC BY 4.0; original label 1 = legitimate")
    run(py, "ml/train_message_model.py",
        "--data", "ml/datasets/raw/uci_sms_spam_collection.tsv",
        "--out", "ml/models/message-v2-candidate.json")
    run(py, "ml/train_pdf_model.py",
        "--data", "ml/datasets/raw/PDFMalware2022.csv",
        "--out", "ml/models/pdf-v2-candidate.json")

    if not args.skip_email:
        run(py, "ml/datasets/download_zenodo_email.py")
        run(py, "ml/train_email_model.py",
            "--data", "ml/.datasets/email/email_zenodo_sanitized.csv",
            "--out", "ml/models/email-v2-candidate.json",
            "--source", "Zenodo Phishing-Email-Detection-Dataset 2025, DOI 10.5281/zenodo.17314806, CC BY 4.0; body,label; positive combines spam/scam/phishing")

    if not args.skip_image:
        run(py, "ml/datasets/prepare_image_corpus.py",
            "--per-class", "3000", "--max-scan", "300000")
        run(py, "ml/train_image_model.py",
            "--cache", "ml/.datasets/image_forensics_zitacron.csv",
            "--out", "ml/models/image-v2-candidate.json")

    print("\nCandidate models created. Do not promote them until source-held-out, external, calibration, false-positive and inference-parity checks pass.")


if __name__ == "__main__":
    main()
