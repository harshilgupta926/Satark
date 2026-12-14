"""Build the list of very popular registered domains whose URL paths are not scored.

On the most popular sites, words like "login" or "account" in the path are normal, and a
lexical model cannot tell them from phishing paths. For those domains only the host is
scored. Domains that host other people's content (where phishing pages are common) are
never on the list, so their paths are always scored.

Source: Majestic Million (CC BY 3.0, credited in NOTICE.md).
Run: python ml/build_popular_domains.py [--top 1000]
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

try:
    from . import train_url_model as host_model
except ImportError:
    import train_url_model as host_model

# Registered domains where anyone can publish pages; phishing kits are hosted on all of these.
USER_CONTENT = {
    "github.io", "githubusercontent.com", "blogspot.com", "blogger.com", "wordpress.com", "wixsite.com", "wix.com",
    "weebly.com", "squarespace.com", "google.com", "googleusercontent.com", "googleapis.com", "web.app",
    "firebaseapp.com", "appspot.com", "amazonaws.com", "cloudfront.net", "azurewebsites.net", "windows.net",
    "netlify.app", "vercel.app", "pages.dev", "workers.dev", "r2.dev", "herokuapp.com", "glitch.me", "000webhostapp.com",
    "ipfs.io", "dropbox.com", "dropboxusercontent.com", "box.com", "onedrive.live.com", "live.com", "sharepoint.com",
    "notion.site", "canva.com", "medium.com", "tumblr.com", "jimdo.com", "webflow.io", "carrd.co", "bit.ly", "t.co",
    "tinyurl.com", "linktr.ee", "forms.gle", "typeform.com", "jotform.com", "surveymonkey.com", "telegra.ph",
}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--majestic", default="ml/.datasets/majestic/majestic_million.csv")
    parser.add_argument("--top", type=int, default=1000)
    parser.add_argument("--out", default="ml/models/popular-domains.json")
    parser.add_argument("--web-out", default="web/src/lib/models/popular-domains.json")
    args = parser.parse_args()
    domains: list[str] = []
    for host in host_model.load(args.majestic):
        domain = host_model.registered_domain(host)
        if domain in USER_CONTENT or domain in domains:
            continue
        domains.append(domain)
        if len(domains) >= args.top:
            break
    # The genuine domains of brands SATARK checks for impersonation (web/src/lib/link-identity.mjs).
    identity = Path("web/src/lib/link-identity.mjs").read_text(encoding="utf-8")
    block = identity[identity.index("const BRANDS = {"):]
    block = block[: block.index("};")]
    brand_domains = sorted({d for d in re.findall(r"'([a-z0-9.-]+\.[a-z]{2,})'", block)} - USER_CONTENT)
    domains = sorted(set(domains) | set(brand_domains))
    payload = {"source": "Majestic Million (CC BY 3.0) plus brand domains from web/src/lib/link-identity.mjs", "top": args.top,
               "purpose": "URL paths on these registered domains are not scored; user-content hosts are excluded",
               "domains": sorted(domains)}
    text = json.dumps(payload, separators=(",", ":")) + "\n"
    for out in (args.out, args.web_out):
        Path(out).write_text(text, encoding="utf-8", newline="\n")
    print(f"{len(domains)} popular registered domains written")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
