# SATARK model training and evaluation

The JSON files in \`ml/models/\` are the currently shipped weight artifacts. Reviewed, redistributable training data now lives under \`ml/datasets/raw/\`; larger corpora are acquired into the ignored \`ml/.datasets/\` cache.

The new dataset work creates candidate artifacts and deliberately does not overwrite shipped weights. A successful training run is not proof of generalization. Keep candidate weights separate until source/time-held-out evaluation, threshold validation, model-card review and JavaScript/Python inference parity pass.

## Quick start

    python -m pip install numpy scikit-learn ucimlrepo
    python -m pip install "datasets[vision]" pillow

Train candidates from the committed datasets and approved acquisition scripts:

    python ml/datasets/train_candidates.py

Options:

    python ml/datasets/train_candidates.py --skip-email
    python ml/datasets/train_candidates.py --skip-image

The full workflow downloads a ~391 MB Zenodo email corpus and streams a bounded sample from the 1.79 TB Zitacron image dataset. Downloads and derived caches stay under \`ml/.datasets/\` (gitignored).

## Individual trainers

    python ml/datasets/prepare_uci.py --out-dir ml/.datasets/uci
    python ml/train_url_model.py --phish ml/.datasets/uci/phiusiil_phishing_hosts.txt --benign ml/.datasets/uci/phiusiil_benign_hosts.txt --out ml/models/url-host-v2-candidate.json

    python ml/train_message_model.py --data ml/datasets/raw/uci_sms_spam_collection.tsv --out ml/models/message-v2-candidate.json
    python ml/train_email_model.py --data ml/.datasets/email/email_zenodo_sanitized.csv --out ml/models/email-v2-candidate.json
    python ml/train_pdf_model.py --data ml/datasets/raw/PDFMalware2022.csv --out ml/models/pdf-v2-candidate.json

    python ml/datasets/prepare_image_corpus.py --per-class 5000 --per-source-per-class 1000 --max-scan 500000
    python ml/train_image_model.py --cache ml/.datasets/image_forensics_zitacron.csv --out ml/models/image-v2-candidate.json

See [datasets/README.md](datasets/README.md) for data provenance, licensing, schemas, caveats and model promotion gates.

## Validation

The shared \`training_validation.py\` rejects empty or single-class train/validation/test splits. Email and image trainers use stratified group folds when sender/source IDs are available. URL training splits by registered domain. The SMS and PDF trainers still use seeded random splits after exact duplicate/filename cleanup; their current corpora do not provide sufficient campaign/source grouping metadata.

The parity fixture checks that JavaScript and Python inference agree for saved feature examples. It does not validate raw-file preprocessing parity, source/campaign leakage or detection quality on current threats.

Never present an advisory score as a calibrated probability or safety verdict.
