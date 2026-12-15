#!/usr/bin/env python3
"""Train a full-URL risk model: v4's host features plus path and query tokens.

Data
* Phishing: PhiUSIIL phishing URLs (UCI, CC BY 4.0). Label 0 in that file is phishing.
* Benign: PhiUSIIL legitimate URLs (all bare homepages), Majestic Million hosts outside
  the reserved half (CC BY 3.0), and real deep links from popular domains sampled from
  the Common Crawl index (ml/collect_benign_urls.py).

PhiUSIIL's legitimate URLs never have a path, so classes are balanced within each
(host label count, has path) stratum. Neither host depth nor the mere presence of a
path can then predict the label.

Split by registered domain, 80/10/10 (train/threshold/test). Three extra checks:
* deep links from reserved popular domains (never trained on): false-alarm rate
* reserved Majestic homepages: false-alarm rate
* the same checks for the live host-only model, for comparison
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import random
import re
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

try:
    from . import train_url_model as host_model
except ImportError:
    import train_url_model as host_model

SEED = 20261213
MAX_FEATURES = 30000
EXTENSIONS = {"php", "html", "htm", "asp", "aspx", "jsp", "cgi", "js", "exe", "zip", "apk", "pdf", "doc", "docx", "shtml"}
_WORD = re.compile(r"[a-z]{3,20}")
_HEX = re.compile(r"[0-9a-f]{16,}")
_NUM = re.compile(r"[0-9]{6,}")


def split_url(raw: str) -> tuple[str, str, str] | None:
    """(host, path, query) with the host normalised as in v4, or None if unusable."""
    raw = raw.strip()
    if not raw:
        return None
    text = raw if "://" in raw else "http://" + raw
    try:
        parts = urlsplit(text)
    except ValueError:
        return None
    host = host_model.host_of(text)
    if not host:
        return None
    return host, parts.path or "", parts.query or ""


def path_tokens(path: str, query: str) -> set[str]:
    tokens: set[str] = set()
    # A trailing slash is cosmetic: "/news/" is "/news" and "/" is no path. Training homepages had none while
    # many phishing URLs end in "/", so without this the slash alone became a phishing signal.
    path = path.rstrip("/")
    lowered = path.lower()
    segments = [segment for segment in lowered.split("/") if segment]
    tokens.add(f"@pdepth{min(len(segments), 6)}")
    tokens.add(f"@plen{host_model.bucket(len(path), [0, 10, 25, 50, 80, 120])}")
    params = parse_qsl(query, keep_blank_values=True)
    tokens.add(f"@qn{min(len(params), 4)}")
    tokens.add(f"@qlen{host_model.bucket(len(query), [0, 20, 60, 150])}")
    if segments:
        last = segments[-1]
        if "." in last:
            ext = last.rsplit(".", 1)[1]
            tokens.add(f"@ext_{ext}" if ext in EXTENSIONS else "@ext_other")
    if "%" in path or "%" in query:
        tokens.add("@pct")
    if "@" in path or "@" in query:
        tokens.add("@at")
    if "//" in path:
        tokens.add("@dslash")
    if re.search(r"[a-z0-9.-]+\.(?:com|net|org|io|xyz|top|info)(?![0-9a-z_])", lowered):
        tokens.add("@domain_in_path")
    for segment in segments:
        if _HEX.search(segment):
            tokens.add("@hexseg")
        if _NUM.search(segment):
            tokens.add("@numseg")
        for word in _WORD.findall(segment):
            tokens.add("w:" + word)
    for key, value in params:
        key = key.lower()[:24]
        if re.fullmatch(r"[a-z_][a-z0-9_.-]*", key):
            tokens.add("k:" + key)
        if "@" in value:
            tokens.add("@email_in_query")
        if value.lower().startswith(("http:", "https:", "//")):
            tokens.add("@url_in_query")
    return tokens


def feature_tokens(url_parts: tuple[str, str, str]) -> set[str]:
    host, path, query = url_parts
    return host_model.feature_tokens(host_model.doc(host)) | path_tokens(path, query)


def has_path(url_parts: tuple[str, str, str]) -> bool:
    return bool(url_parts[1].rstrip("/")) or bool(url_parts[2])


# Everyday sites in the forms people paste them; none of these may be flagged.
KNOWN_SITES = ["google.com", "github.com", "amazon.in", "wikipedia.org", "microsoft.com", "apple.com", "bbc.co.uk",
               "onlinesbi.sbi", "sbi.co.in", "hdfcbank.com", "icicibank.com", "irctc.co.in", "flipkart.com", "paytm.com",
               "phonepe.com", "uidai.gov.in", "incometax.gov.in", "youtube.com", "linkedin.com", "zomato.com"]


def read_phiusiil(path: Path) -> tuple[list[tuple], list[tuple]]:
    phishing, legitimate = [], []
    csv.field_size_limit(10**7)
    with path.open(encoding="utf-8", errors="replace", newline="") as handle:
        for row in csv.DictReader(handle):
            parts = split_url(row.get("URL", ""))
            if parts:
                (phishing if row.get("label") == "0" else legitimate).append(parts)
    return phishing, legitimate


def read_deeplinks(paths: str | Path) -> list[tuple]:
    """Read one or more comma-separated label<TAB>url files."""
    out = []
    for path in (Path(item) for item in str(paths).split(",") if item):
        if not path.exists():
            continue
        for line in path.read_text(encoding="utf-8").splitlines():
            _, _, url = line.partition("\t")
            parts = split_url(url)
            if parts:
                out.append(parts)
    return out


def balance(phishing, benign, rng):
    strata: dict[tuple, dict[int, list]] = {}
    for label, rows in ((1, phishing), (0, benign)):
        for parts in rows:
            key = (host_model.label_count(parts[0]), has_path(parts))
            strata.setdefault(key, {1: [], 0: []})[label].append(parts)
    P, B = [], []
    for key in sorted(strata):
        group = strata[key]
        take = min(len(group[1]), len(group[0]))
        for rows, out in ((group[1], P), (group[0], B)):
            rows = sorted(rows)
            rng.shuffle(rows)
            out.extend(rows[:take])
    return P, B


def main() -> int:
    import numpy as np
    from sklearn.feature_extraction.text import CountVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.metrics import roc_auc_score

    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--phiusiil", default="ml/.datasets/uci/PhiUSIIL_Phishing_URL_Dataset.csv")
    ap.add_argument("--majestic", default="ml/.datasets/majestic/majestic_million.csv")
    ap.add_argument("--deeplinks", default="ml/.datasets/commoncrawl/benign_deeplinks_train.tsv")
    ap.add_argument("--deeplinks-holdout", default="ml/.datasets/commoncrawl/benign_deeplinks_holdout.tsv")
    ap.add_argument("--live-model", default="ml/models/url-host-v6.json")
    ap.add_argument("--out", default="ml/candidates/url-full-candidate.json")
    ap.add_argument("--name", default="satark-url-full-v3")
    ap.add_argument("--report", default="evaluation/url-full-candidate.json")
    ap.add_argument("--extra-phishing", default="",
                    help="Plain list of phishing URLs, one per line (e.g. Phishing.Database phishing-links-ACTIVE.txt, MIT)")
    ap.add_argument("--extra-phishing-cap", type=int, default=200000,
                    help="Deterministic sample size from the extra list (lowest SHA-256 of each URL)")
    ap.add_argument("--extra-benign-hosts", default="",
                    help="Comma-separated plain host lists added as genuine homepages (e.g. Chrome UX Report origins, CC BY 4.0)")
    ap.add_argument("--exclude-hosts", default="",
                    help="Comma-separated host lists never used in training (evaluation-reserved sets)")
    ap.add_argument("--max-features", type=int, default=MAX_FEATURES)
    a = ap.parse_args()
    rng = random.Random(SEED)

    phishing, legitimate = read_phiusiil(Path(a.phiusiil))
    if a.extra_phishing:
        lines = [l.strip() for l in Path(a.extra_phishing).read_text(encoding="utf-8", errors="replace").splitlines()]
        lines = sorted({l for l in lines if l.startswith(("http://", "https://"))}, key=lambda l: hashlib.sha256(l.encode()).hexdigest())
        extra = [p for p in (split_url(l) for l in lines[: a.extra_phishing_cap]) if p]
        print(f"extra phishing URLs from {a.extra_phishing}: {len(extra)}")
        phishing = phishing + extra
    majestic = [(h, "", "") for h in dict.fromkeys(host_model.load(a.majestic))]
    deeplinks = read_deeplinks(Path(a.deeplinks))
    for path in (item for item in a.extra_benign_hosts.split(",") if item):
        extra_hosts = list(dict.fromkeys(host_model.load(path)))
        print(f"extra genuine homepages from {path}: {len(extra_hosts)}")
        majestic = majestic + [(h, "", "") for h in extra_hosts]
    excluded = set()
    for path in (item for item in a.exclude_hosts.split(",") if item):
        excluded.update(host_model.load(path))
    reserved = lambda parts: host_model.reserved_for_evaluation(host_model.registered_domain(parts[0]))  # noqa: E731
    benign = [p for p in legitimate + majestic + deeplinks if not reserved(p) and p[0] not in excluded]
    phishing = [p for p in phishing if not reserved(p) and p[0] not in excluded]
    benign_hosts = {p[0] for p in benign}
    conflicts = {p[0] for p in phishing} & benign_hosts
    phishing = [p for p in phishing if p[0] not in conflicts]
    benign = [p for p in dict.fromkeys(benign) if p[0] not in conflicts]
    print(f"phishing URLs {len(phishing)} (with path {sum(map(has_path, phishing))}); benign {len(benign)} "
          f"(with path {sum(map(has_path, benign))}); conflicting hosts dropped {len(conflicts)}")

    P, B = balance(phishing, benign, rng)
    rows = P + B
    y = np.array([1] * len(P) + [0] * len(B))
    groups = [host_model.registered_domain(p[0]) for p in rows]
    uniq = sorted(set(groups))
    rng.shuffle(uniq)
    bucket_of = {g: (0 if i % 10 < 8 else 1 if i % 10 == 8 else 2) for i, g in enumerate(uniq)}
    part = np.array([bucket_of[g] for g in groups])
    print(f"balanced: {len(P)} per class; with path {sum(map(has_path, P))} per class")

    vectorizer = CountVectorizer(analyzer=feature_tokens, binary=True, max_features=a.max_features, min_df=5)
    vectorizer.fit([r for r, p in zip(rows, part) if p == 0])
    X = vectorizer.transform(rows)
    clf = LogisticRegression(C=0.5, max_iter=500, solver="liblinear")  # same settings as url-host-v4
    clf.fit(X[part == 0], y[part == 0])

    val_s, val_y = clf.decision_function(X[part == 1]), y[part == 1]
    benign_val = np.sort(val_s[val_y == 0])
    thr_high = float(benign_val[int(0.99 * len(benign_val))])
    thr_elev = float(benign_val[int(0.95 * len(benign_val))])
    test_s, test_y = clf.decision_function(X[part == 2]), y[part == 2]
    test_rows = [r for r, p in zip(rows, part) if p == 2]

    live = json.loads(Path(a.live_model).read_text(encoding="utf-8"))

    def live_score(parts):
        return live["bias"] + sum(live["weights"].get(t, 0.0) for t in host_model.feature_tokens(host_model.doc(parts[0])))

    def rates(scores, labels, thr):
        scores, labels = np.asarray(scores), np.asarray(labels)
        pred = scores >= thr
        tp = int((pred & (labels == 1)).sum()); fp = int((pred & (labels == 0)).sum())
        fn = int((~pred & (labels == 1)).sum()); tn = int((~pred & (labels == 0)).sum())
        return {"recall": round(tp / max(tp + fn, 1), 4), "false_positive_rate": round(fp / max(fp + tn, 1), 4),
                "precision_at_balanced_prior": round(tp / max(tp + fp, 1), 4), "tp": tp, "fp": fp, "fn": fn, "tn": tn}

    live_test = [live_score(r) for r in test_rows]
    with_path = np.array([has_path(r) for r in test_rows])
    holdout_links = read_deeplinks(Path(a.deeplinks_holdout))
    popular_holdout = [p for p in majestic if reserved(p)][:20000]

    def flagged(model_scores, thr):
        return round(float(np.mean(np.asarray(model_scores) >= thr)), 4) if len(model_scores) else None

    cand = lambda items: clf.decision_function(vectorizer.transform(items)) if items else []  # noqa: E731
    report = {
        "candidate": a.name,
        "test_split": {"rows": int((part == 2).sum()), "with_path": int(with_path.sum())},
        "candidate_test": {"roc_auc": round(float(roc_auc_score(test_y, test_s)), 4),
                           "high": rates(test_s, test_y, thr_high), "elevated": rates(test_s, test_y, thr_elev),
                           "high_on_urls_with_path": rates(test_s[with_path], test_y[with_path], thr_high)},
        "live_host_model_test": {"roc_auc": round(float(roc_auc_score(test_y, live_test)), 4),
                                 "high": rates(live_test, test_y, live["thresholds"]["high"]),
                                 "elevated": rates(live_test, test_y, live["thresholds"]["elevated"]),
                                 "high_on_urls_with_path": rates(np.asarray(live_test)[with_path], test_y[with_path], live["thresholds"]["high"])},
        "false_alarms_on_reserved_popular_deep_links": {
            "count": len(holdout_links),
            "candidate_high": flagged(cand(holdout_links), thr_high), "candidate_elevated": flagged(cand(holdout_links), thr_elev),
            "live_high": flagged([live_score(p) for p in holdout_links], live["thresholds"]["high"]),
            "live_elevated": flagged([live_score(p) for p in holdout_links], live["thresholds"]["elevated"])},
        "false_alarms_on_reserved_popular_homepages": {
            "count": len(popular_holdout),
            "candidate_high": flagged(cand(popular_holdout), thr_high),
            "candidate_elevated": flagged(cand(popular_holdout), thr_elev),
            "live_high": flagged([live_score(p) for p in popular_holdout], live["thresholds"]["high"]),
            "live_elevated": flagged([live_score(p) for p in popular_holdout], live["thresholds"]["elevated"])},
        "false_alarms_on_reserved_popular_homepages_with_trailing_slash": {
            "candidate_high": flagged(cand([(h, "/", "") for h, _, _ in popular_holdout]), thr_high),
            "candidate_elevated": flagged(cand([(h, "/", "") for h, _, _ in popular_holdout]), thr_elev)},
    }
    known_forms = [split_url(form) for site in KNOWN_SITES
                   for form in (site, f"https://{site}/", f"https://www.{site}/", f"https://www.{site}/login", f"https://{site}/search?q=test")]
    known_scores = cand(known_forms)
    report["known_sites_flagged"] = [
        {"url": f"{p[0]}{p[1]}{'?' + p[2] if p[2] else ''}", "score": round(float(s), 3),
         "band": "high" if s >= thr_high else "elevated"}
        for p, s in zip(known_forms, known_scores) if s >= thr_elev]
    print(json.dumps(report, indent=2))
    Path(a.report).parent.mkdir(parents=True, exist_ok=True)
    Path(a.report).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")

    inv = {i: t for t, i in vectorizer.vocabulary_.items()}
    coef = clf.coef_[0]
    model = {
        "name": a.name, "kind": "binary-token-logistic-regression", "input": "full URL (host + path + query)",
        "bias": round(float(clf.intercept_[0]), 6),
        "thresholds": {"elevated": round(thr_elev, 6), "high": round(thr_high, 6)},
        "weights": {inv[int(i)]: round(float(coef[i]), 6) for i in np.nonzero(coef)[0]},
        "training": {"seed": SEED, "phishing_per_class": len(P),
                     "source": "PhiUSIIL phishing URL dataset (UCI, CC BY 4.0); Majestic Million (CC BY 3.0); "
                               "deep links sampled from the Common Crawl URL index (commoncrawl.org terms of use)",
                     "deeplinks_train_sha256": hashlib.sha256(b"".join(Path(p).read_bytes() for p in a.deeplinks.split(",") if Path(p).exists())).hexdigest(),
                     "split": "registered-domain-disjoint 80/10/10; classes balanced per (host label count, has path); "
                              "half of Majestic registered domains reserved",
                     "sources": ["PhiUSIIL (UCI, CC BY 4.0)", "Majestic Million (CC BY 3.0)",
                                 "Common Crawl index deep links (ml/collect_benign_urls.py)"],
                     "phiusiil_sha256": hashlib.sha256(Path(a.phiusiil).read_bytes()).hexdigest()},
        "metrics": {"test_roc_auc": report["candidate_test"]["roc_auc"],
                    "at_high_threshold": {**report["candidate_test"]["high"], "threshold": round(thr_high, 6)},
                    "at_elevated_threshold": {**report["candidate_test"]["elevated"], "threshold": round(thr_elev, 6)},
                    "comparison_with_live_host_model": report},
        "limitations": "Lexical signal from the URL text only; it does not open the page. Advisory, not a verdict.",
    }
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    Path(a.out).write_text(json.dumps(model, separators=(",", ":"), sort_keys=True), encoding="utf-8")
    print("features:", len(model["weights"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
