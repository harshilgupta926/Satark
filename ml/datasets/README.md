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

## Additional high-value sources

These sources broaden the candidate pool. They are deliberately marked as candidates rather than automatically approved training inputs: a public download page does not itself grant redistribution or commercial-use rights.

| Task | Source | Reported scale | Rights / decision |
|---|---|---:|---|
| phishing-multiformat | [cic-trap4phish-2025](https://www.unb.ca/cic/datasets/trap4phish2025.html) | 2,098,576; {"document_samples":80000,"qr_images":1000000,"url_strings":1048576} | Check dataset download terms and cite paper; page describes dataset, no blanket licence assumed |
| email-phishing | [cambridge-phishing-emails](https://www.cambridgecybercrime.uk/datasets.html) | Not stated | Research access / terms by request; do not mirror without permission |
| email-fraud | [cambridge-419-scam-emails](https://www.cambridgecybercrime.uk/datasets.html) | 75,000 | Research access / terms by request; do not mirror without permission |
| email-spam | [cambridge-spam-email](https://www.cambridgecybercrime.uk/datasets.html) | Not stated | Research access / terms by request; do not mirror without permission |
| email-phishing | [hf-phishing-dataset-ealvaradob](https://huggingface.co/datasets/ealvaradob/phishing-dataset) | Not stated | Verify dataset card and upstream component licences before use |
| email-phishing | [hf-seven-phishing-email-datasets](https://huggingface.co/datasets/puyang2025/seven-phishing-email-datasets) | 203,000 | Verify dataset card and component licences |
| email-sms-phishing | [hf-phishing-texts](https://huggingface.co/datasets/David-Egea/phishing-texts) | 20,300 | Verify dataset card and upstream terms |
| sms-smishing | [hf-bengali-smishing](https://huggingface.co/datasets/shariul-islam/bengali-sms-smishing-dataset) | 7,010 | Verify dataset card and licence |
| email-url-phishing | [hf-turkish-phishing](https://huggingface.co/datasets/OsmanCan/turkish_phishing_dataset) | Not stated | Verify dataset card and licence |
| fraud-text-multimodal | [rockenzo-fraud-corpus](https://github.com/RockENZO/data) | 194,913; {"fraud":93196,"legitimate":101717} | Mixed upstream licences; redistribution and commercial rights not established |
| spam-malware-mixed | [skibidibois-spam-malware-corpus](https://huggingface.co/datasets/Skibidibois2000/spam-malware-detection-dataset) | Not stated; {"spam_train_raw":232430,"spam_train_clean":87798,"malware_pe":39669} | Mixed licences; inspect each source INFO.md; some licences unknown |
| security-scenarios | [open-malsec](https://huggingface.co/buckets/Sqlmyadmin/open-malsec-bucket) | 1,104 | Check bucket card and individual subset terms |
| network-ids-code-security | [cyberset](https://huggingface.co/datasets/mvd001/cyberset) | Not stated | Mixed; NF-UQ-NIDS-v2 non-commercial restriction; GPL-3.0 applies to MegaVul-derived code subset |
| network-intrusion | [cic-ids2017](https://www.unb.ca/cic/datasets/ids-2017.html) | 2,800,000 | Verify dataset terms; cite official paper and dataset |
| network-intrusion | [cse-cic-ids2018](https://www.unb.ca/cic/datasets/ids-2018.html) | Not stated | Verify dataset terms; cite official paper and dataset |
| android-malware | [cicmalDroid-2020](https://www.unb.ca/cic/datasets/maldroid-2020.html) | 17,000 | Verify dataset terms and Android sample access conditions |
| android-malware | [cccs-cic-andmal2020](https://www.unb.ca/cic/datasets/andmal2020.html) | Not stated | Verify dataset terms and sample access conditions |

### Dataset selection notes

- **CIC-Trap4Phish 2025 is the largest immediate opportunity:** the official page describes 20,000 examples for each of DOC/DOCX, XLS/XLSX, PDF and HTML, plus 1,000,000 QR images and 1,048,576 URL strings. It can materially expand quishing and attachment coverage. Acquire from the official CIC page, inspect format-specific schemas and terms, and use static feature data where possible. Never execute malicious samples. See [official dataset description](https://www.unb.ca/cic/datasets/trap4phish2025.html).
- **Email:** Cambridge Cybercrime Centre offers historical phishing, advance-fee fraud and spam collections, but access/terms must be arranged. Hugging Face aggregations are leads, not automatically cleared sources. Deduplicate and split by campaign/source; scrub personal data.
- **Multilingual SMS:** the Bengali smishing corpus is a useful candidate. Preserve language metadata and evaluate each language separately rather than assuming English-trained thresholds transfer.
- **Network / Android:** CIC IDS and Android malware corpora could support future defensive telemetry and APK risk features. They do not directly improve the existing URL, message, email, PDF or image classifiers without new feature pipelines. Use isolated analysis environments for APKs and malware.
- **Mixed-license aggregations:** RockENZO's 194,913-row fraud corpus, Skibidibois' multi-corpus spam/malware data and Cyberset contain useful leads, but their own documentation flags mixed or restricted source rights. Do not redistribute or train production models from them until each component is cleared.
- **Synthetic security scenarios:** Open-MalSec's 1,104 curated/synthetic examples can support regression and scenario tests, not headline model performance.

## Actual data committed to this repository

- `raw/uci_sms_spam_collection.tsv`: 5,574 privacy-minimized SMS records (4,827 ham / 747 spam), CC BY 4.0. Phone-like strings, email addresses and active URLs were redacted; attribution and exact preparation counts are in [raw/README.md](raw/README.md).
- Train the existing message classifier directly from the committed file:

      python ml/train_message_model.py --data ml/datasets/raw/uci_sms_spam_collection.tsv

## Larger email corpus acquisition

The [Zenodo Phishing-Email-Detection-Dataset](https://zenodo.org/records/17314806) is CC BY 4.0 and includes a 391 MB merged CSV covering nine public email corpora. Its published MD5 is checked before use. Run:

      python ml/datasets/download_zenodo_email.py
      python ml/train_email_model.py --data ml/.datasets/email/email_zenodo_sanitized.csv

The downloader redacts URLs, email addresses, phone-like strings and IPv4 addresses, removes exact duplicates, records provenance, and deletes the raw upstream CSV by default. The corpus groups spam, scams and phishing under its positive label; do not interpret the resulting score as phishing-only detection.

The email trainer now supports the Zenodo `body,label` schema. It groups by sender domain or source when those fields exist; for body-only data, it uses a seeded random split and records that source/campaign isolation was unavailable.

## Fit with SATARK's current trainers

- URL: ml/train_url_model.py accepts one host per line for phishing and benign classes. prepare_uci.py converts PhiUSIIL raw URLs into that format and ignores precomputed features.
- SMS: ml/train_message_model.py expects a tab-separated ham/spam label and message. prepare_uci.py creates that format. This is a historical baseline, not a modern smishing corpus.
- Email: do not use a source merely because it appears on Kaggle or Hugging Face. Require explicit dataset-level licensing, documented labels, sender/campaign grouping and permission to derive model weights. The current email model's provenance and split design need separate review.
- PDF: ml/train_pdf_model.py expects CIC-Evasive-PDFMal2022 feature CSV columns. It trains on static feature rows, not raw PDFs.
- Image: the current image trainer uses ELA/pixel tokens. Its old Hemg/AI-vs-Real-images source has no declared licence; do not fetch it again. The replacement candidate is a large AI-vs-real corpus with source-level provenance. The current trainer needs source/generator-held-out splits before any model replacement.

## Reproducible setup

## Data committed in this PR

| File | Actual records | Labels | Licence / handling |
|---|---:|---|---|
| `raw/uci_sms_spam_collection.tsv` | 5,574 | 4,827 ham / 747 spam | UCI CC BY 4.0; phone-like strings, emails and active URLs redacted |
| `raw/PDFMalware2022.csv` | 10,026 | 5,557 malicious / 4,468 benign | CIC permits redistribution with citation; feature-only CSV, no malware binaries |

Attribution and privacy notes for SMS are in [raw/README.md](raw/README.md). The PDF dataset must be cited as Maryam Issakhani, Princy Victor, Ali Tekeoglu, and Arash Habibi Lashkari, “PDF Malware Detection Based on Stacking Learning,” ICISSP, February 2022.

## Install optional acquisition dependencies:

    python -m pip install ucimlrepo pandas

Prepare UCI URL and SMS datasets:

    python ml/datasets/prepare_uci.py --out-dir ml/.datasets/uci

This writes phiusiil_phishing_hosts.txt, phiusiil_benign_hosts.txt, uci_sms.tsv and provenance.json. Then run:

    python ml/train_url_model.py --phish ml/.datasets/uci/phiusiil_phishing_hosts.txt --benign ml/.datasets/uci/phiusiil_benign_hosts.txt
    python ml/train_message_model.py --data ml/datasets/raw/uci_sms_spam_collection.tsv

The script normalizes labels, removes invalid URLs and duplicate host/message entries, records source metadata and hashes prepared outputs. The URL trainer performs its own registered-domain split. The SMS trainer's existing random split is not campaign-aware; treat it as a historical baseline and do not claim modern smishing generalization.

### PDF acquisition

The CIC-Evasive-PDFMal2022 feature CSV is already committed at `ml/datasets/raw/PDFMalware2022.csv` (10,026 rows; 5,557 malicious / 4,468 benign). Train directly:

    python ml/train_pdf_model.py --data ml/datasets/raw/PDFMalware2022.csv

Keep the official CIC citation with any derived model. Do not execute malware PDFs; training uses extracted tabular features only.

### Image acquisition and training gate

The training source is [Zitacron/real-vs-ai-corpus](https://huggingface.co/datasets/Zitacron/real-vs-ai-corpus), a 12.3M-row CC BY 4.0 stream with per-row source and licence fields. Stream a bounded sample; no image binaries are committed. Prepare and train:

    python ml/datasets/prepare_image_corpus.py --per-class 3000 --max-scan 300000
    python ml/train_image_model.py --cache ml/.datasets/image_forensics_zitacron.csv --out ml/models/image-v2-candidate.json

The preparer retains source IDs/licences, hashes pixels, filters unapproved licences and caps samples per source. The trainer uses StratifiedGroupKFold so upstream source groups do not cross train/validation/test. The separate [AIGC Detection Benchmark](https://huggingface.co/datasets/TheKernel01/AIGC-Detection-Benchmark) is test-only; reserve it for independent external evaluation, never training.

## Safety, licensing and governance

1. Never commit raw malware, suspicious PDFs, active phishing URLs as clickable links, private email, personal data or large image corpora.
2. Do not visit malicious URLs to validate them. Parse URL strings offline.
3. Keep raw data under ml/.datasets/ (already ignored by the root .gitignore).
4. Preserve each source's licence, citation, revision, download date, label mapping and SHA-256.
5. Review upstream component licences as well as aggregate dataset cards.
6. Keep duplicates and near-duplicates out of validation/test splits.
7. Report class-wise precision, recall, F1, PR-AUC, ROC-AUC, confusion matrix, calibration and false-positive rates at chosen thresholds. Maintain source/time-held-out tests.
8. Never treat a model score as a calibrated probability or safety verdict.

See docs/MODEL_CARDS.md and ml/README.md. The machine-readable inventory is ml/datasets/catalog.json.
