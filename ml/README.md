# Model training and evaluation

The JSON files in `ml/models/` are the shipped weight artifacts. Some reviewed, redistributable feature/text datasets are now committed under `ml/datasets/raw/`; larger corpora are acquired into the ignored `ml/.datasets/` cache. Each artifact records the SHA-256 of the input bytes used for
that run, but the exact inputs for every shipped model are not retained here.
Running a trainer with new data creates a candidate model; it does not reproduce the shipped weights or validate their reported metrics. Keep candidate weights separate until external validation and JS/Python parity checks pass.

The parity fixture checks that JavaScript and Python inference agree for saved
feature examples. It does not validate dataset rights, raw-file preprocessing
parity, source/campaign leakage, or detection quality on current threats. Review
the limitations in [`docs/MODEL_CARDS.md`](../docs/MODEL_CARDS.md) before using
or regenerating an artifact. In particular, the image dataset currently has no
dataset card or declared license, so do not fetch it for retraining until its
reuse rights and image provenance are verified.

With reviewed inputs and the project’s Python dependencies installed, the
trainers accept:

```text
python ml/train_url_model.py --phish <reviewed-phishing-host-list> --benign <reviewed-benign-host-list>
python ml/train_message_model.py --data <reviewed-message-dataset>
python ml/train_email_model.py --data <reviewed-email-dataset>
python ml/train_pdf_model.py --data <reviewed-pdf-feature-dataset.csv>
python ml/train_image_model.py --cache <reviewed-image-feature-cache.csv> --out ml/models/image-v2-candidate.json
```

Each trainer now rejects an empty or single-class train/validation/test split
before fitting or calculating thresholds and metrics. This prevents a run from
reporting metrics when a split cannot represent both classes; it does not make
the source data representative or the resulting model reliable by itself.

Do not copy newly generated model files into the web application until dataset
rights, feature-extraction parity, split methodology, threshold selection,
metrics, and parity fixtures have been reviewed. Never present an advisory
score as a calibrated probability or a safety verdict.
