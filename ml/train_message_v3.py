#!/usr/bin/env python3
"""Train a short-message (SMS) candidate and compare it with the live model on the same held-out messages.

Training data (all CC BY 4.0):
* UCI SMS Spam Collection (committed privacy-minimised derivative), random 90%.
* Mishra & Soni (2022) SMS Phishing Dataset, Mendeley 10.17632/f45bkkt8pr.1: half of the rows not already in UCI.
* Optional (--with-synthetic): the dev half (row_id first hex digit 0-7) of Ridham115/indian-scam-sms-synthetic-audited,
  LLM-written Indian messages. Labelled as synthetic everywhere it is reported.

Held-out tests, never used for training or thresholds:
* UCI: the other 10%.
* Mishra & Soni: the other half (real smishing and spam collected from screenshots).
* Ahmed & Islam (2025) Financial scams detection dataset, Mendeley 10.17632/znsk27yk3h.2: real Bangla/English
  financial scam and genuine messages from Bangladesh. Never trained on.
* Indian synthetic holdout half (row_id 8-f), reported separately as synthetic.

Thresholds come from a validation slice of the training rows.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import random
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ml.train_message_model import feature_tokens  # noqa: E402

SEED = 20261215
UCI = "ml/datasets/raw/uci_sms_spam_collection.tsv"
MISHRA = "ml/.datasets/mishra_sms/Dataset_5971.csv"
BD = "ml/.datasets/bd_fin_scam/Financial scams detection dataset/Financial scams detection dataset.csv"
INDIAN = ".work/data/indian-sms/synthetic_audited.csv"


def key(text: str) -> str:
    return re.sub(r"\s+", " ", text.strip().lower())


def load():
    rows: dict[str, list] = {"train": [], "test_uci": [], "test_mishra": [], "test_bd": [], "dev_indian": [], "test_indian": []}
    seen: set[str] = set()
    uci = []
    for line in open(UCI, encoding="utf-8", errors="ignore"):
        lab, _, msg = line.rstrip("\n").partition("\t")
        if lab in ("ham", "spam") and msg and key(msg) not in seen:
            seen.add(key(msg)); uci.append((msg, int(lab == "spam"), "UCI"))
    random.Random(SEED).shuffle(uci)
    cut = int(.9 * len(uci))
    rows["train"] += uci[:cut]; rows["test_uci"] = uci[cut:]

    fresh = []
    with open(MISHRA, encoding="utf-8", errors="replace", newline="") as f:
        for r in csv.DictReader(f):
            txt, lab = (r.get("TEXT") or "").strip(), (r.get("LABEL") or "").strip().lower()
            if lab in ("ham", "spam", "smishing") and len(key(txt)) >= 10 and key(txt) not in seen:
                seen.add(key(txt)); fresh.append((txt, int(lab != "ham"), "Mishra " + lab))
    random.Random(SEED + 1).shuffle(fresh)
    rows["test_mishra"], kept = fresh[: len(fresh) // 2], fresh[len(fresh) // 2:]
    rows["train"] += kept

    with open(BD, encoding="utf-8-sig", errors="replace", newline="") as f:
        for r in csv.DictReader(f):
            txt, lab = (r.get("message") or "").strip(), (r.get("label") or "").strip().lower()
            if lab in ("scam", "ham") and len(key(txt)) >= 5 and key(txt) not in seen:
                seen.add(key(txt)); rows["test_bd"].append((txt, int(lab == "scam"), "Bangladesh " + lab))

    with open(INDIAN, encoding="utf-8", errors="replace", newline="") as f:
        for r in csv.DictReader(f):
            item = (r["text"], int(r["label"] == "scam"), "Indian synthetic " + r["label"])
            rows["dev_indian" if int(r["row_id"][0], 16) < 8 else "test_indian"].append(item)
    return rows


def score(model: dict, texts):
    import numpy as np
    w, b = model["weights"], model["bias"]
    return np.asarray([b + sum(w.get(t, 0.0) for t in feature_tokens(x)) for x in texts])


def report(model: dict, rows, name: str) -> dict:
    import numpy as np
    from sklearn.metrics import roc_auc_score
    out = {"model": name}
    for part in ("test_uci", "test_mishra", "test_bd", "test_indian"):
        data = rows[part]
        s = score(model, [r[0] for r in data]); y = np.asarray([r[1] for r in data])
        hi, el = model["thresholds"]["high"], model["thresholds"]["elevated"]
        out[part] = {"n_scam": int(y.sum()), "n_genuine": int((y == 0).sum()),
                     "roc_auc": round(float(roc_auc_score(y, s)), 4),
                     "scam_high": round(float((s[y == 1] >= hi).mean()), 4),
                     "scam_elevated_or_high": round(float((s[y == 1] >= el).mean()), 4),
                     "genuine_high": round(float((s[y == 0] >= hi).mean()), 4),
                     "genuine_elevated_or_high": round(float((s[y == 0] >= el).mean()), 4)}
    return out


def main() -> int:
    import numpy as np
    from sklearn.feature_extraction.text import CountVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.metrics import roc_auc_score

    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--with-synthetic", action="store_true")
    ap.add_argument("--max-features", type=int, default=12000)
    ap.add_argument("--C", type=float, default=1.0)
    ap.add_argument("--name", default="satark-message-v3")
    ap.add_argument("--out", default="ml/candidates/message-v3-candidate.json")
    ap.add_argument("--report", default="evaluation/message-v3-same-test.json")
    a = ap.parse_args()

    rows = load()
    train = rows["train"] + (rows["dev_indian"] if a.with_synthetic else [])
    random.Random(SEED + 2).shuffle(train)
    cut = int(.88 * len(train))
    fit, val = train[:cut], train[cut:]
    cv = CountVectorizer(analyzer=feature_tokens, binary=True, max_features=a.max_features, min_df=2)
    X = cv.fit_transform([r[0] for r in fit]); y = np.asarray([r[1] for r in fit])
    clf = LogisticRegression(C=a.C, max_iter=2000, solver="liblinear", class_weight="balanced").fit(X, y)
    vs = clf.decision_function(cv.transform([r[0] for r in val])); vy = np.asarray([r[1] for r in val])
    ham = np.sort(vs[vy == 0])
    high, elevated = float(ham[int(.99 * len(ham))]), float(ham[int(.95 * len(ham))])
    inv = {i: t for t, i in cv.vocabulary_.items()}
    model = {"name": a.name, "kind": "binary-token-logistic-regression", "bias": round(float(clf.intercept_[0]), 6),
             "thresholds": {"elevated": round(elevated, 6), "high": round(high, 6)},
             "weights": {inv[int(i)]: round(float(clf.coef_[0][i]), 6) for i in np.nonzero(clf.coef_[0])[0]}}

    real = rows["test_uci"] + rows["test_mishra"] + rows["test_bd"]
    ts = score(model, [r[0] for r in real]); ty = np.asarray([r[1] for r in real])

    def rate(thr):
        p = ts >= thr; tp = int((p & (ty == 1)).sum()); fp = int((p & (ty == 0)).sum())
        fn = int((~p & (ty == 1)).sum()); tn = int((~p & (ty == 0)).sum())
        return {"threshold": thr, "recall": tp / max(tp + fn, 1), "false_positive_rate": fp / max(fp + tn, 1),
                "precision": tp / max(tp + fp, 1), "tp": tp, "fp": fp, "fn": fn, "tn": tn}

    hasher = hashlib.sha256()
    for path in (UCI, MISHRA, BD) + ((INDIAN,) if a.with_synthetic else ()):
        hasher.update(Path(path).read_bytes())
    sources = ["UCI SMS Spam Collection (Almeida & Hidalgo, 2011; CC BY 4.0; privacy-minimized committed derivative)",
               "SMS Phishing Dataset (Mishra & Soni, 2022, Mendeley Data, DOI 10.17632/f45bkkt8pr.1; CC BY 4.0), half"]
    if a.with_synthetic:
        sources.append("Ridham115/indian-scam-sms-synthetic-audited (CC BY 4.0; LLM-written, synthetic), dev half")
    model["training"] = {
        "source": " + ".join(sources), "dataset_sha256": hasher.hexdigest(), "seed": SEED,
        "examples": len(train), "license_policy": "CC BY 4.0 only",
        "split": ("held-out test, deduplicated against training: UCI random 10%, Mishra & Soni other half, "
                  "Ahmed & Islam 2025 Bangladesh financial scams (never trained; disjoint source)"
                  + ("; Indian synthetic holdout half (row_id 8-f), disjoint from the trained dev half" if a.with_synthetic else "")),
    }
    model["metrics"] = {"test_roc_auc": float(roc_auc_score(ty, ts)), "test_examples": int(len(ty)),
                        "test_spam": int(ty.sum()), "at_high_threshold": rate(high), "at_elevated_threshold": rate(elevated),
                        "note": "real held-out messages only (UCI, Mishra & Soni, Bangladesh); synthetic results are in the report"}
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(model, separators=(",", ":"), sort_keys=True), encoding="utf-8")

    live = json.loads(Path("ml/models/archive/message-v2.json").read_text(encoding="utf-8"))
    result = {"test": "same held-out messages for both models; see ml/train_message_v3.py docstring",
              "results": [report(live, rows, "satark-message-v2 (live)"), report(model, rows, a.name + " candidate")]}
    Path(a.report).parent.mkdir(parents=True, exist_ok=True)
    Path(a.report).write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(result, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
