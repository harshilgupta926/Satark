#!/usr/bin/env python3
"""Train an email wording candidate on many real mail sources and test it on mail it never saw.

Data (all CC BY 4.0 / Apache-2.0 / MIT):
* "Phishing Email Curated Datasets" (Champa, Rabbi & Zibran; Zenodo 10.5281/zenodo.8339691, CC BY 4.0)
* Dizzzy0x00/LLMGen-Phishing-Email-Dataset, GPT file (Apache-2.0)
* darkknight25/phishing_benign_email_dataset (MIT)

Held-out test, never used for training or thresholds:
* Enron (all of it). TREC 2005 is left out entirely because its legitimate mail is Enron mail, and the
  Nazario_5 / Nigerian_5 files are left out because their legitimate rows come from the same old corpora.
* Nazario phishing dated 2019-2022 (training uses only 2015-2018: a forward-in-time test).
* Nigerian advance-fee mail dated 2006 or later (training uses only earlier mail).
* CEAS 2008 mail whose sender domain hashes into the upper half (training uses the lower half).

Any training email whose normalised text also appears in a test set is dropped.
The production model is scored on exactly the same test set, so the comparison is like for like.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ml.train_message_model import feature_tokens  # noqa: E402
from ml.inference import EMAIL_MIN_CHARS  # noqa: E402

SEED = 20261214
MAX_CHARS = 3000
Z = "ml/.datasets/zenodo_email"
H = "ml/.datasets/hf_email"


def norm_key(text: str) -> str:
    return hashlib.sha256(re.sub(r"\s+", " ", text).strip().lower().encode("utf-8")).hexdigest()


def bucket(value: str) -> int:
    return int(hashlib.sha256(value.encode("utf-8")).hexdigest()[0], 16)


def sender_domain(sender: str) -> str:
    match = re.search(r"@([A-Za-z0-9.\-]+)", sender or "")
    return match.group(1).lower().rstrip(">.") if match else (sender or "unknown").strip().lower()


def year(date: str) -> int | None:
    match = re.search(r"\b(19|20)\d\d\b", date or "")
    return int(match.group(0)) if match else None


def zenodo(name: str):
    csv.field_size_limit(2**31 - 1)
    with open(Path(Z) / name, encoding="utf-8", errors="replace", newline="") as handle:
        for row in csv.DictReader(handle):
            label = str(row.get("label", "")).strip()
            if label not in ("0", "1"):
                continue
            text = (row.get("subject") or "") + "\n" + (row.get("body") or "")
            yield int(label), text, row


# Tokens that describe how a corpus was collected rather than what a scam says: the collector's own
# address (Nazario mail is addressed to jose@monkey.org), years, text-encoding residue, mailing-list
# footers, and the link marker (several corpora had their links stripped, others did not).
# Enron's own name, city and phone area code are dropped too, so the Enron test is not won on the company name.
# Portuguese/Spanish function words are dropped because only the phishing side has any non-English mail.
ARTIFACT = re.compile(r"(?:^|[ wb])(?:jose|monkey|nazario|utf|listinfo|mailman|unsubscribe|mailing|list|lists|"
                      r"taint|sourceforge|spamassassin|admindb|researchers|enron|houston|hou|ect|713|"
                      r"um|uma|si|que|en|para|el|la|los|las|por|del|seu|sua|voc|os|de|do|da|"
                      r"(?:19|20)\d\d)(?: |$)")
ENCODED_WORD = re.compile(r"=\?[\w-]+\?[bBqQ]\?[^?\s]*\?=")
ADDRESS = re.compile(r"\S+\s?@\s?\S+")


def clean(text: str) -> str:
    """What a reader sees: decode MIME-encoded subject words, drop quoted-printable residue and addresses."""
    def decode(match: re.Match) -> str:
        try:
            from email.header import decode_header, make_header
            return str(make_header(decode_header(match.group(0))))
        except Exception:  # noqa: BLE001 - leave undecodable text out rather than keep the residue
            return " "
    text = ENCODED_WORD.sub(decode, text)
    text = re.sub(r"=(?:20|3[dD]|09)", " ", text)
    return ADDRESS.sub(" ", text)


def keep_token(token: str) -> bool:
    if token == "@url" or (token[:1] == "w" and len(token) == 2):
        return False
    word = token[1:]
    if token[:1] == "w" and (re.fullmatch(r"[a-z]\d|\d[a-z]", word) or
                             (re.fullmatch(r"[a-f0-9]{3,8}", word) and re.search(r"\d", word) and re.search(r"[a-f]", word))):
        return False  # colour codes and encoding residue such as fcf4, b1
    return not ARTIFACT.search(token[1:] if token[:1] in "wb" else token) and not ARTIFACT.search(" " + token[1:] + " ")


def usable(text: str) -> bool:
    return len(text.strip()) >= EMAIL_MIN_CHARS


def collect():
    """Return (train, test). Each row: (text, kind, source, group). kind: legit, phish, spam."""
    train, test = [], []
    for name in ("SpamAssasin.csv", "TREC_06.csv", "TREC_07.csv", "Ling.csv"):
        for label, text, row in zenodo(name):
            group = name + ":" + sender_domain(row.get("sender", "")) if row.get("sender") is not None else name + ":" + str(bucket(text))
            train.append((text, "spam" if label else "legit", name, group))
    for label, text, row in zenodo("CEAS_08.csv"):
        domain = sender_domain(row.get("sender", ""))
        target = test if bucket(domain) >= 8 else train
        target.append((text, "spam" if label else "legit", "CEAS_08", "CEAS:" + domain))
    for label, text, _ in zenodo("Enron.csv"):
        test.append((text, "spam" if label else "legit", "Enron", "Enron"))
    for label, text, row in zenodo("Nazario.csv"):
        y = year(row.get("date", ""))
        if y is not None and y >= 2019:
            test.append((text, "phish", "Nazario 2019-2022", "Nazario-test"))
        else:
            train.append((text, "phish", "Nazario 2015-2018", "Nazario:" + sender_domain(row.get("sender", ""))))
    for label, text, row in zenodo("Nigerian_Fraud.csv"):
        y = year(row.get("date", ""))
        if y is not None and 2006 <= y <= 2026:
            test.append((text, "phish", "Nigerian 2006+", "Nigerian-test"))
        else:
            train.append((text, "phish", "Nigerian before 2006", "Nigerian:" + sender_domain(row.get("sender", ""))))
    csv.field_size_limit(2**31 - 1)
    with open(Path(H) / "GPT.csv", encoding="utf-8-sig", errors="replace", newline="") as handle:
        for row in csv.DictReader(handle):
            if str(row.get("label")) not in ("0", "1"):
                continue
            text = row.get("content") or ""
            train.append((text, "phish" if row["label"] == "1" else "legit", "LLMGen", "LLMGen:" + str(bucket(text))))
    other = Path("ml/.datasets/enron_cmu/other-users.jsonl")
    if other.exists():
        for line in open(other, encoding="utf-8"):
            item = json.loads(line)
            train.append((item["text"], "legit", "Enron other mailboxes", "enron:" + item["user"]))
    for line in open(Path(H) / "dk.jsonl", encoding="utf-8"):
        item = json.loads(line)
        text = (item.get("subject") or "") + "\n" + (item.get("body") or "")
        kind = "phish" if item.get("label") == "phishing" else "legit"
        train.append((text, kind, "darkknight25", "dk:" + sender_domain(item.get("spoofed_sender") or item.get("sender") or "")))

    def dedupe(rows):
        seen, out = set(), []
        for text, kind, source, group in rows:
            if "FOLDER INTERNAL DATA" in text:
                continue
            text = re.sub(r"\s+", " ", clean(text)).strip()
            if not usable(text):
                continue
            key = norm_key(text)
            if key in seen:
                continue
            seen.add(key)
            out.append((text, kind, source, group, key))
        return out

    def prefix(text: str) -> str:
        words = re.findall(r"[a-z0-9]+", text.lower())
        return " ".join(words[:60]) if len(words) >= 25 else ""

    test = dedupe(test)
    test_keys = {row[4] for row in test}
    test_prefixes = {prefix(row[0]) for row in test} - {""}
    # Drop exact copies and copies of the same opening (forwarded or re-sent mail) of any test email.
    train = [row for row in dedupe(train) if row[4] not in test_keys and prefix(row[0]) not in test_prefixes]
    return train, test


def scores_for(model: dict, texts: list[str]):
    import numpy as np
    weights, bias = model["weights"], model["bias"]
    cap = model.get("max_chars", MAX_CHARS)
    return np.asarray([bias + sum(weights.get(t, 0.0) for t in feature_tokens(text[:cap])) for text in texts])


def report(model: dict, test, label: str) -> dict:
    import numpy as np
    from sklearn.metrics import roc_auc_score
    texts = [row[0] for row in test]
    s = scores_for(model, texts)
    elevated, high = model["thresholds"]["elevated"], model["thresholds"]["high"]
    out = {"model": label, "by_source": {}}
    for source in sorted({(row[2], row[1]) for row in test}):
        idx = [i for i, row in enumerate(test) if (row[2], row[1]) == source]
        values = s[idx]
        out["by_source"][f"{source[1]}:{source[0]}"] = {
            "count": len(idx),
            "elevated_or_high": round(float((values >= elevated).mean()), 4),
            "high": round(float((values >= high).mean()), 4),
        }
    phish = np.asarray([row[1] == "phish" for row in test])
    legit = np.asarray([row[1] == "legit" for row in test])
    keep = phish | legit
    out["roc_auc_phish_vs_legit"] = round(float(roc_auc_score(phish[keep], s[keep])), 4)
    enron = np.asarray([row[1] == "legit" and row[2] == "Enron" for row in test])
    legit_scores = np.sort(s[legit])
    for fpr in (0.01, 0.05):
        cut = legit_scores[min(int((1 - fpr) * len(legit_scores)), len(legit_scores) - 1)]
        out[f"phish_caught_at_{int(fpr * 100)}pct_legit_false_alarms"] = round(float((s[phish] > cut).mean()), 4)
    out["enron_legit_count"] = int(enron.sum())
    enron_scores = np.sort(s[enron])
    for fpr in (0.01, 0.05):
        cut = enron_scores[min(int((1 - fpr) * len(enron_scores)), len(enron_scores) - 1)]
        out[f"phish_caught_at_{int(fpr * 100)}pct_enron_false_alarms"] = round(float((s[phish] > cut).mean()), 4)
    return out


def main() -> int:
    import numpy as np
    from sklearn.feature_extraction.text import CountVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.metrics import roc_auc_score

    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--spam-weight", type=float, default=0.0, help="0 drops spam; >0 trains spam as a positive with this weight")
    ap.add_argument("--max-features", type=int, default=40000)
    ap.add_argument("--C", type=float, default=1.0)
    ap.add_argument("--calibrate-on", default="TREC_06.csv",
                    help="legitimate mail of this training source is kept out of training and only sets the thresholds")
    ap.add_argument("--name", default="satark-email-v3")
    ap.add_argument("--out", default="ml/candidates/email-v3-candidate.json")
    ap.add_argument("--report", default="evaluation/email-v3-same-test.json")
    a = ap.parse_args()

    train, test = collect()
    calibration = [r for r in train if r[2] == a.calibrate_on and r[1] == "legit"]
    rows = [r for r in train if r[2] != a.calibrate_on and (r[1] != "spam" or a.spam_weight > 0)]
    # Validation: training rows whose group hashes to 0-1 (about 1/8), used only for thresholds and C.
    val = [r for r in rows if bucket(r[3]) < 2]
    fit = [r for r in rows if bucket(r[3]) >= 2]
    y_fit = np.asarray([0 if r[1] == "legit" else 1 for r in fit])
    w_fit = np.asarray([a.spam_weight if r[1] == "spam" else 1.0 for r in fit])
    pos, neg = w_fit[y_fit == 1].sum(), w_fit[y_fit == 0].sum()
    w_fit = np.where(y_fit == 1, w_fit * (neg / pos), w_fit)

    probe = CountVectorizer(analyzer=feature_tokens, binary=True, min_df=3)
    probe.fit([r[0][:MAX_CHARS] for r in fit])
    counts = probe.transform([r[0][:MAX_CHARS] for r in fit]).sum(axis=0).A1
    ranked = sorted(((counts[i], t) for t, i in probe.vocabulary_.items() if keep_token(t)), reverse=True)
    cv = CountVectorizer(analyzer=feature_tokens, binary=True, vocabulary=sorted(t for _, t in ranked[:a.max_features]))
    X_fit = cv.transform([r[0][:MAX_CHARS] for r in fit])
    clf = LogisticRegression(C=a.C, max_iter=2000, solver="liblinear")
    clf.fit(X_fit, y_fit, sample_weight=w_fit)

    val_phish_legit = [r for r in val if r[1] != "spam"]
    X_val = cv.transform([r[0][:MAX_CHARS] for r in val_phish_legit])
    y_val = np.asarray([0 if r[1] == "legit" else 1 for r in val_phish_legit])
    val_scores = clf.decision_function(X_val)
    benign = np.sort(clf.decision_function(cv.transform([r[0][:MAX_CHARS] for r in calibration]))
                     if calibration else val_scores[y_val == 0])
    elevated = float(benign[min(int(.95 * len(benign)), len(benign) - 1)])
    high = float(benign[min(int(.99 * len(benign)), len(benign) - 1)])

    inverse = {index: token for token, index in cv.vocabulary_.items()}
    weights = {inverse[int(i)]: round(float(clf.coef_[0][i]), 6) for i in np.nonzero(clf.coef_[0])[0]}
    model = {"name": a.name, "kind": "binary-token-logistic-regression", "bias": round(float(clf.intercept_[0]), 6),
             "thresholds": {"elevated": round(elevated, 6), "high": round(high, 6)}, "weights": weights,
             "max_chars": MAX_CHARS}

    # Held-out metrics, measured on the external test (phishing vs legitimate mail), not on the validation slice.
    test_pl = [r for r in test if r[1] != "spam"]
    t_scores = scores_for(model, [r[0] for r in test_pl])
    t_y = np.asarray([0 if r[1] == "legit" else 1 for r in test_pl])

    def rate(threshold: float) -> dict:
        pred = t_scores >= threshold
        tp = int((pred & (t_y == 1)).sum()); fp = int((pred & (t_y == 0)).sum())
        fn = int((~pred & (t_y == 1)).sum()); tn = int((~pred & (t_y == 0)).sum())
        return {"threshold": threshold, "recall": tp / max(tp + fn, 1), "false_positive_rate": fp / max(fp + tn, 1),
                "precision": tp / max(tp + fp, 1), "tp": tp, "fp": fp, "fn": fn, "tn": tn}

    hasher = hashlib.sha256()
    for path in sorted(Path(Z).glob("*.csv")) + sorted(Path(H).glob("*")) + sorted(Path("ml/.datasets/enron_cmu").glob("*.jsonl")):
        hasher.update(path.name.encode()); hasher.update(path.read_bytes())
    sources = sorted({r[2] for r in fit})
    model["training"] = {
        "source": ("Phishing Email Curated Datasets, Zenodo 10.5281/zenodo.8339691 (CC BY 4.0): SpamAssassin, TREC 2006, "
                   "TREC 2007, Ling, CEAS 2008 lower sender-domain half, Nazario 2015-2018, Nigerian fraud before 2006; "
                   "Dizzzy0x00/LLMGen-Phishing-Email-Dataset GPT file (Apache-2.0); darkknight25/phishing_benign_email_dataset (MIT); "
                   "CMU Enron maildir (FERC release) via SnowZeng/enron_mail (Apache-2.0), 144 mailboxes other than the six "
                   "Enron-Spam test mailboxes"),
        "split": ("external held-out test, deduplicated against training: all Enron, Nazario 2019-2022, Nigerian 2006+, "
                  "CEAS 2008 upper sender-domain half (disjoint); TREC 2005 and Nazario_5/Nigerian_5 excluded; "
                  "thresholds from legitimate mail of a source left out of training (" + a.calibrate_on + ")"),
        "dataset_sha256": hasher.hexdigest(), "seed": SEED, "examples": len(fit) + len(val),
        "fit_examples": len(fit), "spam_weight": a.spam_weight, "sources": sources,
    }
    model["metrics"] = {"test_roc_auc": float(roc_auc_score(t_y, t_scores)), "test_examples": int(len(t_y)),
                        "test_phishing": int(t_y.sum()), "at_high_threshold": rate(high),
                        "at_elevated_threshold": rate(elevated),
                        "validation_roc_auc": float(roc_auc_score(y_val, val_scores))}
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(model, separators=(",", ":"), sort_keys=True), encoding="utf-8")

    live = json.loads(Path("ml/models/archive/email-v2.json").read_text(encoding="utf-8"))
    result = {"test": "same held-out mail for both models; see ml/train_email_v3.py docstring",
              "train_counts": {k: sum(1 for r in fit if r[1] == k) for k in ("legit", "phish", "spam")},
              "results": [report(live, test, "satark-email-v2 (live)"), report(model, test, a.name + " candidate")]}
    Path(a.report).parent.mkdir(parents=True, exist_ok=True)
    Path(a.report).write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(result, indent=2))
    print(json.dumps({k: model["metrics"][k] for k in ("test_roc_auc", "validation_roc_auc")}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
