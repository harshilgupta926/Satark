"""Build the two small lookup tables used by SATARK's sender and lookalike-domain checks.

1. Confusable characters (``web/src/lib/data/confusables-latin.json``) from the Unicode
   Consortium's ``confusables.txt`` (UTS #39; Unicode License v3, see NOTICE.md). Only the
   entries a lowercased host name can contain and whose prototype is plain ``a-z0-9`` are
   kept, so the browser bundle stays small.

   Download: https://www.unicode.org/Public/security/latest/confusables.txt

2. Known SMS sender IDs (``web/src/lib/data/sms-sender-ids.json``) for major Indian banks,
   payment apps and government senders, from TRAI's published list of headers assigned
   by access providers (https://trai.gov.in/sites/default/files/2024-09/List_SMS_Headers_16062020.pdf).
   Pass a plain-text dump of that PDF, one "HEADER Principal Entity Name" per line
   (for example from ``pdftotext`` or pypdf).

Usage:
    python ml/build_lookalike_tables.py confusables <confusables.txt>
    python ml/build_lookalike_tables.py senders <List_SMS_Headers_16062020.txt>
"""

from __future__ import annotations

import json
import re
import sys
import unicodedata
from pathlib import Path

OUT_DIR = Path(__file__).resolve().parent.parent / "web" / "src" / "lib" / "data"
ASCII_TARGET = re.compile(r"^[a-z0-9]{1,2}$")

# Brand key -> principal-entity names as they appear in TRAI's list (exact, case-insensitive).
SENDER_ENTITIES = {
    "sbi": ["STATE BANK OF INDIA", "SBI Cards and Payment Services Limited"],
    "hdfc": ["HDFC BANK LIMITED"],
    "icici": ["ICICI BANK LIMITED"],
    "axis": ["AXIS BANK LIMITED"],
    "kotak": ["Kotak Mahindra Bank Ltd"],
    "pnb": ["PUNJAB NATIONAL BANK"],
    "bob": ["BANK OF BARODA"],
    "canara": ["Canara Bank"],
    "union": ["UNION BANK OF INDIA"],
    "idfc": ["IDFC FIRST BANK LIMITED"],
    "indusind": ["INDUSIND BANK LIMITED"],
    "yes": ["Yes Bank Ltd"],
    "ippb": ["India Post Payments Bank Ltd"],
    "paytm": ["One97 Communications Limited", "PAYTM PAYMENTS BANK LIMITED"],
    "phonepe": ["PHONEPE PRIVATE LIMITED"],
    "amazon": ["AMAZON PAY (INDIA) PRIVATE LIMITED"],
    "flipkart": ["Flipkart Internet Pvt. Ltd."],
    "irctc": ["Indian Railways Catering and Tourism Corporation Limited"],
    "npci": ["NATIONAL PAYMENTS CORPORATION OF INDIA"],
    "incometax": ["DIRECTORATE OF INCOME"],
}


def build_confusables(path: Path) -> dict[str, str]:
    table: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        fields = [part.strip() for part in line.split(";")]
        if len(fields) < 2:
            continue
        source = fields[0].split()
        if len(source) != 1:
            continue
        char = chr(int(source[0], 16))
        target = "".join(chr(int(cp, 16)) for cp in fields[1].split()).lower()
        if char.isascii() or not ASCII_TARGET.match(target):
            continue
        # Host names reach the checker NFKC-folded and lowercased (UTS #46), so other forms never occur.
        if unicodedata.normalize("NFKC", char) != char or char.lower() != char:
            continue
        if not unicodedata.category(char).startswith(("L", "N")):
            continue
        table[char] = target
    return dict(sorted(table.items()))


def build_senders(path: Path) -> dict[str, list[str]]:
    wanted = {name.lower(): brand for brand, names in SENDER_ENTITIES.items() for name in names}
    found: dict[str, set[str]] = {brand: set() for brand in SENDER_ENTITIES}
    for line in path.read_text(encoding="utf-8").splitlines():
        match = re.match(r"^([A-Za-z0-9]{6}) (.+)$", line.strip())
        if not match:
            continue
        brand = wanted.get(match.group(2).strip().lower())
        # Numeric headers are left out: they are reused widely and say nothing about the brand.
        if brand and not match.group(1).isdigit():
            found[brand].add(match.group(1).upper())
    return {brand: sorted(ids) for brand, ids in found.items()}


def main(argv: list[str]) -> int:
    if len(argv) != 3 or argv[1] not in {"confusables", "senders"}:
        print(__doc__)
        return 2
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    source = Path(argv[2])
    if argv[1] == "confusables":
        payload = {
            "source": "https://www.unicode.org/Public/security/latest/confusables.txt",
            "licence": "Unicode License v3 (see NOTICE.md and web/public/licenses/Unicode-License-v3.txt)",
            "note": "Subset: single code points a lowercased host name can contain, mapped to a-z0-9 prototypes.",
            "map": build_confusables(source),
        }
        out = OUT_DIR / "confusables-latin.json"
    else:
        payload = {
            "source": "https://trai.gov.in/sites/default/files/2024-09/List_SMS_Headers_16062020.pdf",
            "note": "Alphabetic 6-character headers TRAI lists for these principal entities (June 2020 list). Not complete: brands add headers over time.",
            "senders": build_senders(source),
        }
        out = OUT_DIR / "sms-sender-ids.json"
    out.write_text(json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n", encoding="utf-8")
    print(out, out.stat().st_size, "bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
