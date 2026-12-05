# SATARK dataset acquisition registry

This directory records reproducible, rights-aware sources for retraining SATARK's advisory detectors. Dataset binaries are deliberately not committed here: raw corpora can be large, may contain active malicious content or third-party material, and belong in the ignored local cache. This repository contains the source registry, preparation code and provenance guidance.

## Recommended sources

| Task | Source | Size / composition | Rights and decision |
|---|---|---|---|
| URL / host | [UCI PhiUSIIL (ID 967)](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset) | 235,795 rows; 134,850 legitimate, 100,945 phishing; raw URL included | CC BY 4.0. Recommended. Extract hostnames from raw URLs; map labels explicitly. |
| URL benchmark | [UCI Phishing Websites (ID 327)](https://archive.ics.uci.edu/dataset/327/phishing+websites) | 11,055 rows; 30 precomputed features | CC BY 4.0. Benchmark only; no raw URL strings for SATARK's hostname model. |
| SMS | [UCI SMS Spam Collection (ID 228)](https://archive.ics.uci.edu/dataset/228/sms+spam+collection) | 5,574 messages; ham/spam | CC BY 4.0. Recommended baseline, but old (2011) and not representative of current targeted smishing. |
| PDF structure | [CIC-Evasive-PDFMal2022](https://www.unb.ca/cic/datasets/pdfmal-2022.html) | 10,025 feature rows; 5,557 malicious, 4,468 benign | Official CIC page explicitly permits redistribution with citation. Recommended baseline. Use feature CSV, not raw samples. |
| AI-generated vs real images | [Zitacron/real-vs-ai-corpus](https://huggingface.co/datasets/Zitacron/real-vs-ai-corpus) | Large streaming corpus; image, label, source dataset and source licence | Dataset card declares CC BY 4.0 and documents 17 upstream sources. Recommended candidate; audit source/license columns and attribution before using a subset. |
| AI-generated vs real images | [LuckyCow/Ai_vs_real_web_images](https://huggingface.co/datasets/LuckyCow/Ai_vs_real_web_images) | 59,872 images; 31,539 real / 28,333 AI | Dataset card declares CC0-1.0. Secondary candidate; web-scraped provenance and labels still need quality checks. |
| Phishing screenshots | [Phish360](https://web.cs.hacettepe.edu.tr/~selman/phish360-dataset/) | 10,748 samples with screenshots, HTML and URLs | Public research download, but no clear dataset redistribution licence is stated on the page. Do not mirror until rights are confirmed. |
| Phishing multimodal | [LNU-Phish](https://lnu-phish.github.io/) | 23,364 websites with URL, HTML, DNS and screenshots | Research access by request; follow the authors' terms. |
| PDF newer candidate | [RIT-PDFMal-2026](https://github.com/Mo-Alani/RIT-PDFMal-2026) | 24,337 feature rows; 13,235 benign / 11,102 malicious | Promising benchmark. Verify exact LICENSE and dataset conditions before use; do not assume code and data share terms. |

## Fit with SATARK's current trainers

- URL: ml/train_url_model.py accepts one host per line for phishing and benign classes. prepare_uci.py converts PhiUSIIL raw URLs into that format and ignores precomputed features.
- SMS: ml/train_message_model.py expects a tab-separated ham/spam label and message. prepare_uci.py creates that format. This is a historical baseline, not a modern smishing corpus.
- Email: do not use a source merely because it appears on Kaggle or Hugging Face. Require explicit dataset-level licensing, documented labels, sender/campaign grouping and permission to derive model weights. The current email model's provenance and split design need separate review.
- PDF: ml/train_pdf_model.py expects CIC-Evasive-PDFMal2022 feature CSV columns. It trains on static feature rows, not raw PDFs.
- Image: the current image trainer uses ELA/pixel tokens. Its old Hemg/AI-vs-Real-images source has no declared licence; do not fetch it again. The replacement candidate is a large AI-vs-real corpus with source-level provenance. The current trainer needs source/generator-held-out splits before any model replacement.

## Reproducible setup

Install optional acquisition dependencies:

    python -m pip install ucimlrepo pandas

Prepare UCI URL and SMS datasets:

    python ml/datasets/prepare_uci.py --out-dir ml/.datasets/uci

This writes phiusiil_phishing_hosts.txt, phiusiil_benign_hosts.txt, uci_sms.tsv and provenance.json. Then run:

    python ml/train_url_model.py --phish ml/.datasets/uci/phiusiil_phishing_hosts.txt --benign ml/.datasets/uci/phiusiil_benign_hosts.txt
    python ml/train_message_model.py --data ml/.datasets/uci/uci_sms.tsv

The script normalizes labels, removes invalid URLs and duplicate host/message entries, records source metadata and hashes prepared outputs. The URL trainer performs its own registered-domain split. The SMS trainer's existing random split is not campaign-aware; treat it as a historical baseline and do not claim modern smishing generalization.

### PDF acquisition

Download the feature CSV from the official CIC-Evasive-PDFMal2022 page, verify any published checksum, and place it under ml/.datasets/pdf/. Then run:

    python ml/train_pdf_model.py --data ml/.datasets/pdf/PDFMalware2022.csv

Keep the official CIC citation with any derived model. Do not execute malware PDFs; training uses extracted tabular features only.

### Image acquisition and training gate

The recommended Hugging Face source is Zitacron/real-vs-ai-corpus. Its card exposes label, source_dataset and source_license. Stream only a bounded subset into a local cache, hash/deduplicate images, retain source metadata, and split by upstream source and generator—not random row. The current image trainer does not yet support source-grouped splits. Do not replace ml/models/image-v1.json until that split and independent evaluation are implemented.

## Safety, licensing and governance

1. Never commit raw malware, suspicious PDFs, active phishing URLs as clickable links, private email, personal data or large image corpora.
2. Do not visit malicious URLs to validate them. Parse URL strings offline.
3. Keep raw data under ml/.datasets/ (already ignored by the root .gitignore).
4. Preserve each source's licence, citation, revision, download date, label mapping and SHA-256.
5. Review upstream component licences as well as aggregate dataset cards.
6. Keep duplicates and near-duplicates out of validation/test splits.
7. Report class-wise precision, recall, F1, PR-AUC, ROC-AUC, confusion matrix, calibration and false-positive rates at chosen thresholds. Maintain source/time-held-out tests.
8. Never treat a model score as a calibrated probability or safety verdict.

See docs/MODEL_CARDS.md and ml/README.md.
