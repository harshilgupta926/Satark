"""Score the active email model on email sources it never trained on.

Data: Champa, Rabbi & Zibran, "Phishing Email Curated Datasets" (Zenodo
10.5281/zenodo.8339691, CC BY 4.0). The SpamAssassin part is left out because the
email model trained on SpamAssassin.

Each email is scored through ml.inference.score_message, exactly as the product does
(subject and body joined, emails shorter than 300 characters go to the SMS model and
are skipped here). Reported per source:

* phishing sources (Nazario, Nigerian_Fraud): share flagged at the elevated and high bands
* legitimate mail (label 0 in Enron and CEAS_08): false-alarm share at each band
* spam (label 1 in Enron and CEAS_08): reported separately; spam is not phishing
* ROC-AUC of phishing against legitimate mail
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from ml import train_message_model as _message  # noqa: E402
from ml.inference import EMAIL_MIN_CHARS, _decide, load_model  # noqa: E402

PHISHING_SOURCES = ("Nazario.csv", "Nigerian_Fraud.csv")
MIXED_SOURCES = ("Enron.csv", "CEAS_08.csv")


def scorer(model_path: str | None):
    """Score like ml.inference.score_message, with the active model or a candidate file."""
    model = load_model("email") if model_path is None else json.loads(Path(model_path).read_text(encoding="utf-8"))

    def score(text: str) -> dict | None:
        stripped = text.strip()
        if len(stripped) < EMAIL_MIN_CHARS:
            return None
        result = _decide(model, _message.feature_tokens(stripped[: model.get("max_chars", 3000)]), "email")
        return result
    return score


def emails(path: Path):
    csv.field_size_limit(2**31 - 1)
    seen: set[str] = set()
    with path.open(encoding="utf-8", errors="replace", newline="") as handle:
        for row in csv.DictReader(handle):
            label = str(row.get("label", "")).strip()
            if label not in ("0", "1"):
                continue
            text = (row.get("subject") or "") + "\n" + (row.get("body") or "")
            key = hashlib.sha256(re.sub(r"\s+", " ", text).strip().lower().encode()).hexdigest()
            if key in seen:
                continue
            seen.add(key)
            yield int(label), text


def auc(positive: list[float], negative: list[float]) -> float:
    ranked = sorted([(s, 1) for s in positive] + [(s, 0) for s in negative])
    rank_sum, i = 0.0, 0
    while i < len(ranked):
        j = i
        while j < len(ranked) and ranked[j][0] == ranked[i][0]:
            j += 1
        mean_rank = (i + j + 1) / 2
        rank_sum += mean_rank * sum(1 for k in range(i, j) if ranked[k][1] == 1)
        i = j
    n_pos, n_neg = len(positive), len(negative)
    return (rank_sum - n_pos * (n_pos + 1) / 2) / (n_pos * n_neg)


def summarise(results: list[dict]) -> dict:
    n = len(results)
    return {
        "count": n,
        "elevated_or_high": round(sum(r["band"] != "low" for r in results) / n, 4) if n else None,
        "high": round(sum(r["band"] == "high" for r in results) / n, 4) if n else None,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--data-dir", default="ml/.datasets/zenodo_email")
    parser.add_argument("--limit-per-source", type=int, default=20000, help="cap per source and label to bound runtime")
    parser.add_argument("--out", default="evaluation/email-external-zenodo.json")
    parser.add_argument("--model", default=None, help="candidate model JSON; default is the active email model")
    parser.add_argument("--phishing", default=",".join(PHISHING_SOURCES), help="comma-separated phishing-only CSVs")
    parser.add_argument("--mixed", default=",".join(MIXED_SOURCES), help="comma-separated CSVs with legitimate (0) and spam (1)")
    args = parser.parse_args()
    phishing_sources = tuple(item for item in args.phishing.split(",") if item)
    mixed_sources = tuple(item for item in args.mixed.split(",") if item)
    score_message = scorer(args.model)

    groups: dict[str, list[dict]] = {}
    skipped_short = 0
    for name in phishing_sources + mixed_sources:
        counts = {0: 0, 1: 0}
        for label, text in emails(Path(args.data_dir) / name):
            if counts[label] >= args.limit_per_source:
                continue
            if len(text.strip()) < EMAIL_MIN_CHARS:
                skipped_short += 1
                continue
            result = score_message(text)
            if result is None or result["model"] != "email":
                continue
            counts[label] += 1
            if name in phishing_sources:
                key = f"phishing:{name.removesuffix('.csv')}"
            else:
                key = f"{'spam' if label else 'legitimate'}:{name.removesuffix('.csv')}"
            groups.setdefault(key, []).append(result)

    phishing = [r["score"] for key, rows in groups.items() if key.startswith("phishing:") for r in rows]
    legitimate = [r["score"] for key, rows in groups.items() if key.startswith("legitimate:") for r in rows]
    report = {
        "model": groups and next(iter(groups.values()))[0]["version"],
        "data": "Phishing Email Curated Datasets, Zenodo 10.5281/zenodo.8339691 (CC BY 4.0); SpamAssassin excluded",
        "skipped_shorter_than_email_threshold": skipped_short,
        "roc_auc_phishing_vs_legitimate": round(auc(phishing, legitimate), 4) if phishing and legitimate else None,
        "by_source": {key: summarise(rows) for key, rows in sorted(groups.items())},
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
