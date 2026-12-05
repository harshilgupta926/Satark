# Dataset attribution and handling

## UCI SMS Spam Collection

The committed file `uci_sms_spam_collection.tsv` is a privacy-minimized derivative of the UCI SMS Spam Collection (Almeida & Hidalgo, 2011).

- Official record: https://archive.ics.uci.edu/dataset/228/sms+spam+collection
- DOI: https://doi.org/10.24432/C5CC84
- Licence: Creative Commons Attribution 4.0 International (CC BY 4.0)
- Upstream mirror used to obtain the source TSV: https://github.com/justmarkham/pycon-2016-tutorial/blob/master/data/sms.tsv
- Original size: 5,574 messages (4,827 ham, 747 spam).
- Label convention: `ham` = legitimate; `spam` = spam / potentially deceptive message.

### Privacy minimization applied to this committed copy

- Phone-number-like strings were replaced with `[PHONE_REDACTED]`.
- Email addresses were replaced with `redacted@example.invalid`.
- URLs were replaced with `https://redacted.invalid` so the trainer retains the presence-of-link signal without retaining active links.
- Labels and message text otherwise remain as supplied.

The resulting file contains 5,574 rows. Redaction counts during preparation: 447 phone-like strings, 7 email addresses and 108 URLs. These counts describe regex matches, not unique people or unique values.

### Citation

Almeida, T. & Hidalgo, J. (2011). SMS Spam Collection [Dataset]. UCI Machine Learning Repository. https://doi.org/10.24432/C5CC84.

Please retain this attribution when using or redistributing the dataset or derived materials.


## CIC-Evasive-PDFMal2022

The committed \`PDFMalware2022.csv\` is the feature-only table from the CIC-Evasive-PDFMal2022 dataset, mirrored from a public GitHub copy of the CIC dataset. The official CIC page explicitly permits redistribution, republication and mirroring provided the dataset and paper are cited.

- Official source: https://www.unb.ca/cic/datasets/pdfmal-2022.html
- Citation: Maryam Issakhani, Princy Victor, Ali Tekeoglu, and Arash Habibi Lashkari, “PDF Malware Detection Based on Stacking Learning,” ICISSP, February 2022.
- Committed CSV: 10,025 data rows, 5,557 Malicious and 4,468 Benign, with 10,025 unique filename hashes.
- The public mirror contained one malformed row whose `Class` value was `NaN`; it was excluded because it is not a labelled sample. The resulting 10,025 labelled rows match the official record count.
- Only extracted feature values are included. No PDF binaries or malware samples are committed.
