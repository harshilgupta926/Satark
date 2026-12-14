# Models

Five learned models ship as plain JSON weight tables in `ml/models/` (copied byte-for-byte to
`web/src/lib/models/`). The browser and Python score identically; `tests/` checks parity to 1e-9. Scores are advisory
triage signals, never calibrated probabilities or safety verdicts.

| Model | Name | Training examples | Test ROC-AUC | Recall (high) | False-positive rate (high) |
|---|---|---:|---:|---:|---:|
| URL hostname | `satark-url-host-v6` | 731,488 | 0.9128 | 0.5732 | 0.0120 |
| Short message | `satark-message-v2` | 5,145 | 0.9776 | 0.9359 | 0.0046 |
| E-mail | `satark-email-v3` | 68,052 | 0.9974 | 0.9895 | 0.0163 |
| PDF structure | `satark-pdf-v2` | 7,419 | 0.9965 | 0.8874 | 0.0033 |
| Windows executable (static) | `satark-pe-static-v1` | 279,870 | 0.9969 | 0.9625 | 0.0140 |
| AI-generated image | `satark-image-v3` | 15 generator families + 4,378 photos (+ recompressed copies) | 0.9303 (unseen generator families); external 0.9066 | 0.4308 (external 0.3725) | 0.0133 (external 0.0067) |

Held-out metrics come from each active model file's `metrics` block. Data sources and terms are in `NOTICE.md`.
The former `satark-url-host-v1/v2`, `satark-message-v1` and `satark-image-v1` artifacts were withdrawn, and the superseded `satark-email-v1` and `satark-pdf-v1` artifacts and the v1 PDF trainer were deleted. The
active URL v4 weights use PhiUSIIL phishing hosts (CC BY 4.0) against PhiUSIIL and Majestic Million (CC BY 3.0)
legitimate hosts, balanced within each host label count (61,813 per class, registered-domain-disjoint split). The
message v2 weights use the privacy-minimized SMS Spam Collection (exact duplicates removed). A v3 trained partly on LLM-written messages was withdrawn before release; synthetic text is never used for training (see docs/MODEL_CARDS.md).
The old Tranco composite and short-email mirror are not used. The image model (`satark-image-v3`) uses only
licence-checked CC BY, CC0/public-domain, Apache-2.0 and CDLA-Permissive-2.0 images, with a generator-disjoint test and a separate external
set; it is weak on unseen generator families and recompressed images (see `docs/MODEL_CARDS.md`). The candidate
workflow uploads review branches; promotion remains a separate, tested code change.

## Static Windows executable model (EMBER2024)

`satark-pe-static-v1` scores EXE/DLL files in the browser from EMBER2024-defined static features (byte and
byte-entropy histograms, string statistics, general, header and data-directory fields). Only feature groups that
JavaScript recomputes exactly are used; `ml/ember_reference.py` (verbatim thrember subset, Apache-2.0) is the parity
oracle, `ml/pe_features.py` the dependency-free Python extractor and `web/src/lib/pe-features.mjs` the browser port.

    python scripts/download_ember2024.py --output-dir ml/.datasets/ember-win64-test --split test --file-type Win64 --max-download-gb 2 --max-extracted-gb 15
    python scripts/download_ember2024.py --output-dir ml/.datasets/ember-win32-test --split test --file-type Win32 --max-download-gb 2 --max-extracted-gb 30
    python -I ml/datasets/prepare_ember_pe.py --input-dir ml/.datasets/ember-win64-test --input-dir ml/.datasets/ember-win32-test --out ml/.datasets/ember-pe-features.npz --provenance ml/datasets/provenance/ember2024-pe-static.json
    python -I ml/train_pe_model.py --features ml/.datasets/ember-pe-features.npz --provenance ml/datasets/provenance/ember2024-pe-static.json --out ml/candidates/pe-static-v1.json --report evaluation/pe_model/ember2024-pe-static-report.json --benign-dir C:/Windows/System32 --benign-dir C:/Windows/SysWOW64
    python scripts/generate_pe_parity_fixture.py   # after promotion

The downloader resumes interrupted transfers with HTTP Range requests and backoff, and publishes an archive only
after its pinned size and SHA-256 match. These scripts need numpy, scikit-learn, lightgbm and pefile; inference does
not. Training uses a temporal split by EMBER2024 collection week; see `docs/MODEL_CARDS.md`.

## Additional committed research data

`ml/datasets/raw/uci_phishing_websites_327.arff` adds the UCI Phishing Websites benchmark (11,055 rows; 30 page/URL indicators; CC BY 4.0; DOI 10.24432/C51W2X). It is not a hostname-only URL model training input. The manifest records its checksum, label counts, duplicate feature vectors and conflicting labels. See [dataset documentation](datasets/README.md).

## Retraining

Trainers take reviewed local data files and write a candidate artifact to `ml/candidates/`. A candidate never replaces a
production model by itself: `python ml/promote.py` checks provenance, licence, split and held-out metrics, compares against
the production model, and only then (with `--apply` and a named reviewer) updates `ml/models/`, `web/src/lib/models/` and the
registry, archiving the previous artifact for rollback. See [docs/MODEL_PROMOTION.md](../docs/MODEL_PROMOTION.md). Regenerate
the parity fixture (`scripts/generate_model_parity_fixture.py`) after a promotion.

```text
python ml/train_url_model.py --phish <hosts.txt> --benign <hosts.txt> [--per-class N] [--out PATH]
python ml/train_message_model.py --data <dataset>
python ml/train_email_model.py --data <dataset>
python ml/train_pdf_v2.py --csv <feature-csv>
python ml/train_image_model.py [--out PATH] [--report PATH]
```

The active URL v3 model uses only UCI PhiUSIIL (CC BY 4.0), hostname-only preprocessing and registered-domain-disjoint
splits. No popularity-list benchmark is claimed.

## Checks run on 2026-12-05

- **Unseen data, e-mail/message model.** 3,000 spam and 3,000 legitimate e-mails from the public Enron-Spam corpus
  (`MWiechmann/enron_spam_data`), none used in training: ROC-AUC 0.9975. 98.7% of the spam scored elevated or high,
  and 2.9% of legitimate mail scored elevated or high (0.8% high). Enron is bulk spam from 2005, not modern phishing,
  so this shows the model generalises across corpora, not that it catches current campaigns.
- **URL features.** Adding eight richer host features (character runs, vowel ratio, label length, credential and brand
  keywords) to the same data and the same domain-level split moved ROC-AUC from 0.9672 to 0.9683. That is within noise,
  so the model was not changed: the limit is the training data, not the features.

## Candidate training pipeline

The dedicated `.github/workflows/ml-licensed-candidates.yml` builds URL and SMS candidates from UCI-only inputs,
records provenance, applies minimum ROC-AUC/FPR gates and uploads artifacts for review. Candidate status is not
production promotion.

The four JSON files in `ml/models/` are the currently shipped weight artifacts. Reviewed, redistributable training data now lives under `ml/datasets/raw/`; larger corpora are acquired into the ignored `ml/.datasets/` cache.

The new dataset work creates candidate artifacts and deliberately does not overwrite shipped weights. A successful training run is not proof of generalization. Keep candidate weights separate until source/time-held-out evaluation, threshold validation, model-card review and JavaScript/Python inference parity pass.

## Quick start

    python -m pip install numpy scikit-learn ucimlrepo
    python -m pip install "datasets[vision]" pillow

Train candidates from the committed datasets and approved acquisition scripts:

    python ml/datasets/train_candidates.py

Options:

    python ml/datasets/train_candidates.py --skip-email
    python ml/datasets/train_candidates.py --skip-image

The full workflow downloads a ~391 MB Zenodo email corpus and about 1.5 GB of licence-checked images (`ml/datasets/fetch_image_sources.py`; resumable, hash-checked). Downloads and derived caches stay under `ml/.datasets/` (gitignored).

## Individual trainers

    python ml/datasets/prepare_uci.py --out-dir ml/.datasets/uci
    python ml/train_url_model.py --phish ml/.datasets/uci/phiusiil_phishing_hosts.txt --benign ml/.datasets/uci/phiusiil_benign_hosts.txt --out ml/candidates/url-host-candidate.json

    python ml/train_message_model.py --data ml/datasets/raw/uci_sms_spam_collection.tsv --out ml/candidates/message-candidate.json
    python ml/train_email_model.py --data ml/.datasets/email/email_zenodo_sanitized.csv --out ml/candidates/email-candidate.json
    python ml/train_pdf_v2.py --csv ml/datasets/raw/PDFMalware2022.csv --out ml/candidates/pdf-candidate.json

    python ml/datasets/fetch_image_sources.py --source all
    python ml/train_image_model.py --out ml/candidates/image-candidate.json --report evaluation/image_model_report.json

See [datasets/README.md](datasets/README.md) for data provenance, licensing, schemas, caveats and model promotion gates.

## Validation

The shared `training_validation.py` rejects empty or single-class train/validation/test splits. Email and image trainers use stratified group folds when sender/source IDs are available. URL training splits by registered domain. The SMS and PDF trainers still use seeded random splits after exact duplicate/filename cleanup; their current corpora do not provide sufficient campaign/source grouping metadata.

The parity fixture checks that JavaScript and Python inference agree for saved feature examples. It does not validate raw-file preprocessing parity, source/campaign leakage or detection quality on current threats.

Never present an advisory score as a calibrated probability or safety verdict.

## Checking SMS detection on your own real messages

`node web/scripts/evaluate-sms-csv.mjs <file.csv>` scores a labelled CSV of messages through the whole product
(nothing leaves the machine) and reports how often scams and genuine messages reach each score band. The only real
Indian set found with an open licence, "Spam SMS in Hindi Language" (NIT Silchar, IEEE DataPort DOI
10.21227/5y8x-n678, CC BY 4.0, 3,894 messages), needs a free IEEE sign-in to download, so it has not been run.
Its messages are mostly Devanagari, which the current SMS model does not read (it uses Latin letters and digits);
rules that use Hindi words still apply.

Two other openly licensed Indian sets were checked and not used, because each mixes written-up or generated
examples with real ones without marking which is which, and the project never trains or measures on such rows:
`anmolshrivastav/scam-ham-india` (Apache-2.0; "real-world" rows merged with "augmented synthetic examples") and
`bolewara/hinglish-scam-text-dataset` (CC BY 4.0; UCI SMS plus 63 hand-written Hinglish messages).
