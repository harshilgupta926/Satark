#!/usr/bin/env python3
"""Leakage check for the email candidate: is held-out phishing caught only because it copies training mail?

For every held-out phishing email, find its most similar training phishing email (Jaccard similarity of
word sets). Report the candidate's catch rates separately for test mail with a close training relative
(similarity >= 0.5) and for mail with none (< 0.3), the genuinely new campaigns.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ml.train_email_v3 import collect, scores_for  # noqa: E402


def words(text: str) -> frozenset:
    return frozenset(re.findall(r"[a-z]{3,}", text.lower()))


def main() -> int:
    model = json.loads(Path(sys.argv[1] if len(sys.argv) > 1 else "ml/candidates/email-v3-candidate.json").read_text())
    train, test = collect()
    train_sets = [words(r[0]) for r in train if r[1] == "phish"]
    index: dict[str, list[int]] = {}
    for i, ws in enumerate(train_sets):
        for w in ws:
            index.setdefault(w, []).append(i)
    rare = {w for w, ids in index.items() if len(ids) <= 200}
    out = {}
    for source in ("Nazario 2019-2022", "Nigerian 2006+"):
        rows = [r for r in test if r[2] == source]
        scores = scores_for(model, [r[0] for r in rows])
        bands = {"close (>=0.5)": [], "middle": [], "new (<0.3)": []}
        for row, score in zip(rows, scores):
            ws = words(row[0])
            candidates = {i for w in ws & rare for i in index[w]}
            best = max((len(ws & train_sets[i]) / max(len(ws | train_sets[i]), 1) for i in candidates), default=0.0)
            key = "close (>=0.5)" if best >= 0.5 else "new (<0.3)" if best < 0.3 else "middle"
            bands[key].append(score)
        out[source] = {k: {"count": len(v),
                           "high": round(sum(s >= model["thresholds"]["high"] for s in v) / len(v), 4) if v else None,
                           "elevated_or_high": round(sum(s >= model["thresholds"]["elevated"] for s in v) / len(v), 4) if v else None}
                       for k, v in bands.items()}
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
