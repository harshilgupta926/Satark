"""Compare the shipped URL scoring (full-URL model plus the popular-domain rule) with the
host-only model on held-out data, using exactly the product's inference code.

Run: python ml/evaluate_url_full.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from ml import train_url_full_model as full  # noqa: E402
from ml import train_url_model as host_model  # noqa: E402
from ml.inference import score_host, score_url  # noqa: E402

CC = "ml/.datasets/commoncrawl"
HOLDOUT = [f"{CC}/benign_deeplinks_holdout.tsv", f"{CC}/pass2/benign_deeplinks_holdout.tsv",
           f"{CC}/pass2/benign_auth_pages_holdout.tsv"]


def rate(urls, scorer, band):
    scored = [scorer(u) for u in urls]
    scored = [s for s in scored if s]
    if not scored:
        return None
    hits = sum(s["band"] == "high" or (band == "elevated" and s["band"] == "elevated") for s in scored)
    return round(hits / len(scored), 4)


def main() -> int:
    links = []
    for path in HOLDOUT:
        p = Path(path)
        if p.exists():
            links += [line.split("\t", 1)[1] for line in p.read_text(encoding="utf-8").splitlines() if "\t" in line]
    auth = [line.split("\t", 1)[1] for line in Path(HOLDOUT[2]).read_text(encoding="utf-8").splitlines() if "\t" in line]
    homepages = [f"https://{h}/" for h in host_model.load("ml/.datasets/majestic/majestic_million.csv", 200000)
                 if host_model.reserved_for_evaluation(host_model.registered_domain(h))][:20000]
    test = [json.loads(line) for line in Path("ml/candidates/url-full-test.jsonl").read_text(encoding="utf-8").splitlines()] \
        if Path("ml/candidates/url-full-test.jsonl").exists() else []
    host_only = lambda u: score_host((full.split_url(u) or ("",))[0])  # noqa: E731
    known = [form for site in full.KNOWN_SITES for form in
             (site, f"https://{site}/", f"https://www.{site}/", f"https://www.{site}/login", f"https://{site}/search?q=test")]
    report = {
        "shipped": "satark-url-full-v1; no learned link score on the top-1,000 popular registered domains and brands' own domains",
        "real_deep_links_held_out": {"count": len(links), "shipped_high": rate(links, score_url, "high"),
                                     "shipped_elevated": rate(links, score_url, "elevated"),
                                     "host_v4_high": rate(links, host_only, "high"),
                                     "host_v4_elevated": rate(links, host_only, "elevated")},
        "real_sign_in_pages_held_out": {"count": len(auth), "shipped_high": rate(auth, score_url, "high"),
                                        "host_v4_high": rate(auth, host_only, "high")},
        "popular_homepages_held_out": {"count": len(homepages), "shipped_high": rate(homepages, score_url, "high"),
                                       "host_v4_high": rate(homepages, host_only, "high")},
        "known_sites_flagged": [{"url": u, **{k: v for k, v in (score_url(u) or {}).items() if k in ("band", "model")}}
                                for u in known if (score_url(u) or {}).get("band") in ("elevated", "high")],
    }
    if test:
        phish = [row["url"] for row in test if row["label"] == 1]
        report["phishing_test_recall"] = {"count": len(phish), "shipped_high": rate(phish, score_url, "high"),
                                          "host_v4_high": rate(phish, host_only, "high")}
    Path("evaluation/url-full-shipped.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
