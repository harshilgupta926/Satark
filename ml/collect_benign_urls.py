"""Collect real benign deep-link URLs from the Common Crawl URL index.

PhiUSIIL's legitimate URLs are all bare homepages, so a model that reads URL paths
cannot be trained on them: it would learn that any path means phishing. This script
samples popular registered domains from the Majestic Million (CC BY 3.0), asks the
Common Crawl CDX index for pages it crawled on each, and keeps up to a dozen distinct
paths per domain that returned HTTP 200 HTML.

Domains are split with the same rule as URL model v4 (reserved_for_evaluation), so
deep links from reserved domains are only ever used to measure false alarms.

Two modes:

* ``--shards``: stream whole CDX index shards from data.commoncrawl.org (the bulk data
  host) and filter them on the fly. Fast; nothing large is stored. Preferred.
* default: ask the CDX API one domain at a time, politely, with backoff. Slow.
"""
from __future__ import annotations

import argparse
import csv
import gzip
import json
import random
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import quote, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
from train_url_model import registered_domain, reserved_for_evaluation  # noqa: E402

USER_AGENT = "satark-ml-dataset-builder/1.0 (benign URL sampling for a phishing classifier)"
# Words phishing URLs reuse. Real pages with these words on popular domains teach the model that the word alone
# is not evidence; without them "/login" on a genuine bank or GitHub scored as phishing.
AUTH_WORDS = ("login", "signin", "sign-in", "logon", "account", "verify", "secure", "update", "auth", "password",
              "wallet", "payment", "billing", "kyc", "register", "reset")
STATIC_SUFFIXES = (".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".pdf", ".xml", ".json")


def majestic_domains(path: Path, top: int) -> list[str]:
    domains: dict[str, None] = {}  # ordered, O(1) membership; a list made --top 300000 run for hours
    with path.open(encoding="utf-8", errors="replace", newline="") as handle:
        for row in csv.DictReader(handle):
            if int(row["GlobalRank"]) > top:
                break
            domain = registered_domain(row["Domain"].strip().lower())
            if domain:
                domains.setdefault(domain)
    return list(domains)


def query(api: str, domain: str, limit: int, attempts: int = 4) -> list[dict]:
    url = f"{api}?url={quote(domain)}&matchType=domain&output=json&limit={limit}&fl=url,status,mime"
    delay = 5.0
    for attempt in range(attempts):
        request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        try:
            with urllib.request.urlopen(request, timeout=90) as response:
                return [json.loads(line) for line in response.read().decode("utf-8", "replace").splitlines() if line.strip()]
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return []
            if exc.code not in (429, 500, 502, 503, 504) or attempt == attempts - 1:
                raise
        except (urllib.error.URLError, TimeoutError, OSError):
            if attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay *= 2
    return []


def pick_paths(rows: list[dict], domain: str, per_domain: int, rng: random.Random) -> list[str]:
    seen_prefix: set[tuple[str, str]] = set()
    picked = []
    candidates = [row for row in rows if row.get("status") == "200" and row.get("mime") == "text/html"]
    rng.shuffle(candidates)
    for row in candidates:
        url = row["url"]
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        if registered_domain(host) != domain or parts.path in ("", "/"):
            continue
        if parts.path.lower().endswith(STATIC_SUFFIXES) or len(url) > 2000:
            continue
        prefix = (host, parts.path.strip("/").split("/", 1)[0].lower())
        if prefix in seen_prefix:
            continue
        seen_prefix.add(prefix)
        picked.append(url)
        if len(picked) >= per_domain:
            break
    return picked


def download_resumable(url: str, target: Path, attempts: int = 30) -> Path:
    """Download to disk, resuming with HTTP Range after dropped connections."""
    target.parent.mkdir(parents=True, exist_ok=True)
    expected = None
    delay = 5.0
    for _ in range(attempts):
        have = target.stat().st_size if target.exists() else 0
        if expected is not None and have >= expected:
            return target
        headers = {"User-Agent": USER_AGENT}
        if have:
            headers["Range"] = f"bytes={have}-"
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=120) as response:
                if have and response.status != 206:
                    have = 0  # server ignored the range; start over
                length = response.headers.get("Content-Length")
                if length is not None:
                    expected = have + int(length)
                with target.open("ab" if have else "wb") as out:
                    while chunk := response.read(1024 * 1024):
                        out.write(chunk)
            if expected is None or target.stat().st_size >= expected:
                return target
        except (urllib.error.URLError, TimeoutError, OSError, ConnectionError) as exc:
            print(f"download interrupted ({type(exc).__name__}) at {target.stat().st_size if target.exists() else 0} bytes; resuming", flush=True)
            time.sleep(delay)
            delay = min(delay * 1.5, 60)
    raise RuntimeError(f"could not finish downloading {url}")


def stream_shards(collection: str, shards: list[int], allowed: set[str], per_domain: int,
                  out_dir: Path, rng: random.Random) -> int:
    """Read CDX shards line by line and keep a spread of deep links per allowed domain."""
    files = {
        False: (out_dir / "benign_deeplinks_train.tsv").open("a", encoding="utf-8"),
        True: (out_dir / "benign_deeplinks_holdout.tsv").open("a", encoding="utf-8"),
    }
    kept_by_domain: dict[str, set[tuple[str, str]]] = {}
    auth_by_domain: dict[str, int] = {}
    auth_files = {
        False: (out_dir / "benign_auth_pages_train.tsv").open("a", encoding="utf-8"),
        True: (out_dir / "benign_auth_pages_holdout.tsv").open("a", encoding="utf-8"),
    }
    kept = 0
    auth_kept = 0
    try:
        for shard in shards:
            url = f"https://data.commoncrawl.org/cc-index/collections/{collection}/indexes/cdx-{shard:05d}.gz"
            local = download_resumable(url, out_dir / "shards" / f"cdx-{shard:05d}.gz")
            lines = 0
            with gzip.open(local, "rt", encoding="utf-8", errors="replace") as rows:
                for line in rows:
                    lines += 1
                    payload = line.partition(" {")[2]  # "surt timestamp {json}"
                    try:
                        record = json.loads("{" + payload)
                    except json.JSONDecodeError:
                        continue
                    if record.get("status") != "200" or record.get("mime") != "text/html":
                        continue
                    page = record.get("url", "")
                    parts = urlsplit(page)
                    host = (parts.hostname or "").lower()
                    domain = registered_domain(host)
                    if domain not in allowed or parts.path in ("", "/") or len(page) > 2000:
                        continue
                    if parts.path.lower().endswith(STATIC_SUFFIXES):
                        continue
                    lowered_path = parts.path.lower()
                    if auth_by_domain.get(domain, 0) < 6 and any(word in lowered_path for word in AUTH_WORDS):
                        auth_by_domain[domain] = auth_by_domain.get(domain, 0) + 1
                        auth_files[reserved_for_evaluation(domain)].write(f"{domain}\t{page}\n")
                        auth_kept += 1
                    seen = kept_by_domain.setdefault(domain, set())
                    prefix = (host, parts.path.strip("/").split("/", 1)[0].lower())
                    if len(seen) >= per_domain or prefix in seen:
                        continue
                    if rng.random() > 0.2:  # spread picks across the shard instead of taking the first rows
                        continue
                    seen.add(prefix)
                    files[reserved_for_evaluation(domain)].write(f"{domain}\t{page}\n")
                    kept += 1
            print(f"shard {shard}: {lines} index lines read, {kept} deep links and {auth_kept} sign-in/account pages "
                  f"kept so far, {len(kept_by_domain)} domains", flush=True)
            for handle in list(files.values()) + list(auth_files.values()):
                handle.flush()
            local.unlink()  # the shard is only needed while it is being filtered
    finally:
        for handle in list(files.values()) + list(auth_files.values()):
            handle.close()
    return kept


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--majestic", default="ml/.datasets/majestic/majestic_million.csv")
    parser.add_argument("--out-dir", default="ml/.datasets/commoncrawl")
    parser.add_argument("--collection", default="CC-MAIN-2026-43")
    parser.add_argument("--top", type=int, default=100000, help="sample from Majestic ranks 1..top")
    parser.add_argument("--domains", type=int, default=3000, help="how many domains to query")
    parser.add_argument("--per-domain", type=int, default=12)
    parser.add_argument("--pause", type=float, default=1.0)
    parser.add_argument("--seed", type=int, default=20261213)
    parser.add_argument("--shards", default="", help="comma-separated CDX shard numbers to stream, e.g. 40,120,200")
    args = parser.parse_args()
    if args.shards:
        out_dir = Path(args.out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        allowed = set(majestic_domains(Path(args.majestic), args.top))
        shards = [int(item) for item in args.shards.split(",") if item.strip()]
        kept = stream_shards(args.collection, shards, allowed, args.per_domain, out_dir, random.Random(args.seed))
        (out_dir / "provenance.json").write_text(json.dumps({
            "source": "Common Crawl CDX index shards", "collection": args.collection, "shards": shards,
            "terms": "https://commoncrawl.org/terms-of-use", "domain_list": f"Majestic Million top {args.top} (CC BY 3.0)",
            "per_domain": args.per_domain, "seed": args.seed, "deep_links_kept": kept,
            "split": "reserved_for_evaluation(domain) from ml/train_url_model.py",
        }, indent=2), encoding="utf-8")
        print(f"done: {kept} deep links")
        return 0

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    done_path = out_dir / "queried_domains.txt"
    done = set(done_path.read_text(encoding="utf-8").split()) if done_path.exists() else set()
    rng = random.Random(args.seed)
    domains = majestic_domains(Path(args.majestic), args.top)
    rng.shuffle(domains)
    api = f"https://index.commoncrawl.org/{args.collection}-index"
    files = {
        False: (out_dir / "benign_deeplinks_train.tsv").open("a", encoding="utf-8"),
        True: (out_dir / "benign_deeplinks_holdout.tsv").open("a", encoding="utf-8"),
    }
    queried = len(done)
    kept = 0
    try:
        with done_path.open("a", encoding="utf-8") as done_file:
            for domain in domains:
                if queried >= args.domains:
                    break
                if domain in done:
                    continue
                try:
                    rows = query(api, domain, 200)
                except Exception as exc:  # keep going; the domain is retried on the next run
                    print(f"skip {domain}: {type(exc).__name__}", flush=True)
                    time.sleep(args.pause * 5)
                    continue
                urls = pick_paths(rows, domain, args.per_domain, rng)
                holdout = reserved_for_evaluation(domain)
                for url in urls:
                    files[holdout].write(f"{domain}\t{url}\n")
                files[holdout].flush()
                done_file.write(domain + "\n")
                done_file.flush()
                queried += 1
                kept += len(urls)
                if queried % 50 == 0:
                    print(f"{queried} domains queried, {kept} deep links kept this run", flush=True)
                time.sleep(args.pause)
    finally:
        for handle in files.values():
            handle.close()
    print(f"done: {queried} domains queried, {kept} deep links kept this run")
    (out_dir / "provenance.json").write_text(json.dumps({
        "source": "Common Crawl URL index (CDX API)", "collection": args.collection,
        "terms": "https://commoncrawl.org/terms-of-use", "domain_list": "Majestic Million (CC BY 3.0)",
        "domains_queried": queried, "per_domain": args.per_domain, "seed": args.seed,
        "split": "reserved_for_evaluation(domain) from ml/train_url_model.py",
    }, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
