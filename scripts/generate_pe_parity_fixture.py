#!/usr/bin/env python3
"""Write web/tests/fixtures/pe-parity.json: synthetic PE-shaped byte strings with their expected features.

The samples are built here from a fixed seed (headers plus pseudo-random bytes and planted strings); none is a real
program and none can run. Expected vectors come from the vendored EMBER2024 reference extractor
(ml/ember_reference.py, needs numpy and pefile) passed through ml/pe_features.vectorize, and expected scores from the
shipped model. tests/test_pe_feature_parity.py and web/tests/pe-model.test.mjs check Python and JavaScript against it.

    python scripts/generate_pe_parity_fixture.py
"""
from __future__ import annotations

import base64
import json
import random
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ml import pe_features  # noqa: E402

FIXTURE = ROOT / "web" / "tests" / "fixtures" / "pe-parity.json"
MODEL = ROOT / "ml" / "models" / "pe-static-v1.json"
PLANTED = [
    b"!This program cannot be run in DOS mode.", b"http://example.test/a?b=c", b"https://example.test/path",
    b"ftp://192.168.10.20/file", b"Connect to 10.0.0.1 now", b"fe80::1:2:3:4 address", b"00:1A:2B:3C:4D:5E mac",
    b"1BoatSLRHtKNngkdXEeobR76b53LETtpyT", b"C:/Windows/Temp/x", b"HKCU\\Software\\Run", b"/dev/null /proc/self",
    b"/bin/sh /usr/lib /tmp/x", b"/URI /FlateDecode /EmbeddedFile", b"<html><SCRIPT>javascript:x.click()</script>",
    b"PowerShell Invoke-Expression Invoke-Command Start-process", b"GET / HTTP/1.1 User-Agent: x Cookie: y",
    b"POST /login", b"internet download base64 ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
    b"crypt encode Decode cache certificate clipboard command create debug delete desktop directory disk",
    b"environment enum exit file hostname install hidden keyboard memory module mutex password privilege",
    b"process remote resource security service shell snapshot system thread token wallet window onclick",
    b"KernelBase.dll", b"\x7f\x7f\x7f\x7f\x7fDEL", b"abcd",
]


def _header(plus: bool, number_of_rvas: int, lfanew: int = 0x80) -> bytearray:
    dos = bytearray(lfanew)
    dos[0:2] = b"MZ"
    struct.pack_into("<13H", dos, 2, 0x90, 3, 0, 4, 0, 0xFFFF, 0, 0xB8, 0, 0, 0, 0x40, 0)
    struct.pack_into("<HH", dos, 0x24, 7, 9)
    struct.pack_into("<I", dos, 0x3C, lfanew)
    machine = 0x8664 if plus else 0x14C
    opt_size = (112 if plus else 96) + 8 * number_of_rvas
    coff = struct.pack("<4sHHIIIHH", b"PE\0\0", machine, 3, 0x5F000000, 0, 0, opt_size, 0x2022 if plus else 0x0102)
    if plus:
        opt = struct.pack("<HBBIIIIIQIIHHHHHHIIIIHHQQQQII", 0x20B, 14, 30, 0x1000, 0x2000, 0, 0x1100, 0x1000,
                          0x140000000, 0x1000, 0x200, 6, 0, 10, 0, 6, 0, 0, 0x8000, 0x400, 0xABCD, 3, 0x8160,
                          0x100000, 0x1000, 0x100000, 0x1000, 0, number_of_rvas)
    else:
        opt = struct.pack("<HBB" + "I" * 9 + "H" * 6 + "I" * 4 + "HH" + "I" * 6, 0x10B, 9, 0, 0x1000, 0x2000, 0, 0x1100, 0x1000, 0x2000,
                          0x400000, 0x1000, 0x200, 5, 1, 0, 0, 5, 1, 0, 0x8000, 0x400, 0, 2, 0x0540, 0x100000,
                          0x1000, 0x100000, 0x1000, 0, number_of_rvas)
    assert len(opt) == (112 if plus else 96)
    return dos + coff + opt


def build_samples() -> list[dict]:
    rng = random.Random(20261213)
    samples = []
    specs = [
        ("pe32_plus_12k", True, 16, 12_288, 16),
        ("pe32_9k", False, 16, 9_000, 12),
        ("pe32_short_1500", False, 16, 1_500, 4),
        ("pe32_plus_10_dirs", True, 10, 6_000, 8),
        ("pe32_dirs_cut_by_eof", False, 16, None, 0),
        ("low_entropy_40k", True, 16, 40_960, 20),
    ]
    for name, plus, rvas, size, planted in specs:
        data = _header(plus, rvas)
        if size is None:  # file ends in the middle of the data-directory table
            data += bytes(range(1, 45))
        else:
            dirs = bytearray(8 * rvas)
            for i in range(rvas):
                struct.pack_into("<II", dirs, 8 * i, 0x1000 * (i + 1) if i % 3 else 0, 0x40 * i)
            data += dirs
            body = bytearray(rng.randbytes(size - len(data))) if name != "low_entropy_40k" else \
                bytearray((i // 512) % 7 for i in range(size - len(data)))
            for _ in range(planted):
                item = rng.choice(PLANTED)
                at = rng.randrange(0, max(1, len(body) - len(item) - 2))
                body[at:at + len(item) + 2] = b"\0" + item + b"\0"
            data += body[: size - len(data)]
        samples.append({"name": name, "bytes": bytes(data)})
    samples.append({"name": "not_pe_text", "bytes": b"MZ but only text " * 20})
    return samples


def expected_entry(sample: dict, model: dict | None) -> dict:
    from ml.ember_reference import reference_raw_features

    data = sample["bytes"]
    mine = pe_features.raw_features(data)
    entry = {"name": sample["name"], "base64": base64.b64encode(data).decode(), "scoreable": mine is not None}
    if mine is None:
        return entry
    reference = reference_raw_features(data)
    if not reference["general"]["is_pe"]:
        raise SystemExit(f"{sample['name']}: pefile rejects a sample that ml/pe_features accepts")
    vector = pe_features.vectorize(reference)
    entry["features"] = vector
    if model is not None:
        score = pe_features.score_gbdt(model, vector)
        entry["score"] = score
        entry["band"] = ("high" if score >= model["thresholds"]["high"] else
                         "elevated" if score >= model["thresholds"]["elevated"] else "low")
    return entry


def render() -> str:
    model = json.loads(MODEL.read_text(encoding="utf-8")) if MODEL.is_file() else None
    cases = [expected_entry(sample, model) for sample in build_samples()]
    return json.dumps({"feature_dim": pe_features.FEATURE_DIM, "model": model["name"] if model else None,
                       "cases": cases}, indent=1) + "\n"


if __name__ == "__main__":
    FIXTURE.write_text(render(), encoding="utf-8", newline="\n")
    print(f"wrote {FIXTURE}")
