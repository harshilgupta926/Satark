#!/usr/bin/env python3
"""Extract legitimate business mail from the CMU Enron maildir, leaving out the Enron-Spam mailboxes.

Source: the CMU Enron Email Dataset (released by FERC), mirrored as SnowZeng/enron_mail on Hugging Face
(Apache-2.0). The six mailboxes used by the Enron-Spam corpus (and so by the Enron test in the Zenodo
"Phishing Email Curated Datasets") are skipped, so training and test mail come from different people.

Output: JSON lines {"user": ..., "text": subject + newline + body}, at most --per-user mails per mailbox,
chosen by a stable hash so reruns give the same sample.
"""
from __future__ import annotations

import argparse
import email
import email.policy
import hashlib
import json
import tarfile
from pathlib import Path

ENRON_SPAM_USERS = {"kaminski-v", "farmer-d", "lokay-m", "beck-s", "williams-w3", "kitchen-l"}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--tar", default="ml/.datasets/enron_cmu/enron_mail_20150507.tar.gz")
    ap.add_argument("--out", default="ml/.datasets/enron_cmu/other-users.jsonl")
    ap.add_argument("--per-user", type=int, default=400)
    a = ap.parse_args()

    picked: dict[str, list[tuple[str, str]]] = {}
    with tarfile.open(a.tar, "r:gz") as tar:
        for member in tar:
            if not member.isfile():
                continue
            parts = member.name.split("/")
            if len(parts) < 3 or parts[0] != "maildir" or parts[1] in ENRON_SPAM_USERS:
                continue
            folder = "/".join(parts[2:-1]).lower()
            if any(word in folder for word in ("deleted", "junk", "spam")):
                continue
            raw = tar.extractfile(member).read()
            message = email.message_from_bytes(raw, policy=email.policy.compat32)
            body = message.get_payload(decode=False)
            if not isinstance(body, str):
                continue
            text = (message.get("Subject") or "") + "\n" + body
            rank = hashlib.sha256(member.name.encode()).hexdigest()
            bucket = picked.setdefault(parts[1], [])
            bucket.append((rank, text))
            if len(bucket) > a.per_user * 4:
                bucket.sort()
                del bucket[a.per_user:]
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    total = 0
    with open(a.out, "w", encoding="utf-8", newline="\n") as handle:
        for user in sorted(picked):
            for _, text in sorted(picked[user])[: a.per_user]:
                handle.write(json.dumps({"user": user, "text": text}) + "\n")
                total += 1
    print(json.dumps({"users": len(picked), "emails": total}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
