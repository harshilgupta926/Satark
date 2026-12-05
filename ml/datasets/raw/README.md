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
