# Models

Five small linear models ship as plain JSON weight tables in `ml/models/` (copied byte-for-byte to
`web/src/lib/models/`). The browser and Python score identically; `tests/` checks parity to 1e-9. Scores are advisory
triage signals, never calibrated probabilities or safety verdicts.

| Model | Name | Training examples | Test ROC-AUC | Recall (elevated) | False-positive rate (elevated) |
|---|---|---|---|---|---|
| URL host | `satark-url-host-v1` | 120000 per class | 0.949 | 0.84 | 0.049 |
| Message text | `satark-message-v1` | 9094 | 0.994 | 0.96 | 0.041 |
| E-mail | `satark-email-v1` | 17105 | 0.998 | 0.99 | 0.024 |
| PDF structure | `satark-pdf-v1` | 10024 | 0.995 | 0.98 | 0.045 |
| Image | `satark-image-v1` | 300 | 0.866 | 0.45 | 0.053 |

Held-out metrics come from each model file's `metrics` block. Data sources and terms are in `NOTICE.md`. The image
model is experimental: it was trained on only 300 images with no documented provenance, so its test split holds just
11 positives. The URL model sees only the host name, so it cannot judge a page's content.

## Retraining

Trainers take reviewed local data files and write a new JSON artifact. Copy a new artifact into `web/src/lib/models/`
only after regenerating the parity fixture (`scripts/generate_model_parity_fixture.py`) and checking held-out metrics.

```text
python ml/train_url_model.py --phish <hosts.txt> --benign <hosts.txt> [--per-class N] [--out PATH]
python ml/train_message_model.py --data <dataset>
python ml/train_email_model.py --data <dataset>
python ml/train_pdf_model.py --data <feature-csv>
python ml/train_image_model.py --cache <feature-csv>
```

A retrain on the current Phishing.Database (300,000 hosts per class) gave ROC-AUC 0.956 against the shipped 0.949 but
lower recall at the high threshold (0.66 against 0.78), so the shipped URL model was kept.

## Checks run on 2026-12-05

- **Unseen data, e-mail/message model.** 3,000 spam and 3,000 legitimate e-mails from the public Enron-Spam corpus
  (`MWiechmann/enron_spam_data`), none used in training: ROC-AUC 0.9975. 98.7% of the spam scored elevated or high,
  and 2.9% of legitimate mail scored elevated or high (0.8% high). Enron is bulk spam from 2005, not modern phishing,
  so this shows the model generalises across corpora, not that it catches current campaigns.
- **URL features.** Adding eight richer host features (character runs, vowel ratio, label length, credential and brand
  keywords) to the same data and the same domain-level split moved ROC-AUC from 0.9672 to 0.9683. That is within noise,
  so the model was not changed: the limit is the training data, not the features.
