"""Static Windows-PE model: feature parity between the EMBER2024 reference, ml/pe_features.py and the browser port.

* Always: the dependency-free Python extractor reproduces the committed fixture (expected vectors were produced by the
  vendored EMBER2024 reference extractor) and the shipped model's scores; the fixture's synthetic samples are current.
* With numpy and pefile installed: the reference extractor is re-run on the fixture samples.
* On Windows with numpy, pefile and Node.js: real benign PE files from System32/SysWOW64 (read-only, never copied or
  committed) are extracted by the reference, by ml/pe_features.py and by web/src/lib/pe-features.mjs, and every value
  must agree to a relative 1e-6; the Python and JavaScript model scores must agree to 1e-9.
"""
from __future__ import annotations

import base64
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

import generate_pe_parity_fixture as generator  # noqa: E402
from ml import pe_features  # noqa: E402

FIXTURE = json.loads(generator.FIXTURE.read_text(encoding="utf-8"))
MODEL = json.loads((ROOT / "ml/models/pe-static-v1.json").read_text(encoding="utf-8"))
HAVE_REFERENCE = all(importlib.util.find_spec(name) for name in ("numpy", "pefile"))
SYSTEM_FILES = [
    r"C:\Windows\System32\notepad.exe", r"C:\Windows\System32\cmd.exe", r"C:\Windows\System32\kernel32.dll",
    r"C:\Windows\System32\user32.dll", r"C:\Windows\System32\shell32.dll", r"C:\Windows\System32\ntdll.dll",
    r"C:\Windows\System32\calc.exe", r"C:\Windows\System32\msvcrt.dll", r"C:\Windows\SysWOW64\kernel32.dll",
    r"C:\Windows\SysWOW64\notepad.exe", r"C:\Windows\SysWOW64\cmd.exe", r"C:\Windows\System32\drivers\tcpip.sys",
]
JS_RUNNER = """
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
const lib = pathToFileURL(process.argv[process.argv.length - 1]).href;
const { peFeatureVector } = await import(lib + '/pe-features.mjs');
const { scorePe } = await import(lib + '/pe-model.mjs');
const out = {};
for (const path of JSON.parse(readFileSync(0, 'utf8'))) {
  const bytes = new Uint8Array(readFileSync(path));
  const v = peFeatureVector(bytes);
  out[path] = v ? { features: Array.from(v), score: scorePe(bytes).score } : null;
}
process.stdout.write(JSON.stringify(out));
"""


def close(a: float, b: float) -> bool:
    return abs(a - b) <= 1e-6 * max(1.0, abs(a), abs(b))


class PeFixtureTests(unittest.TestCase):
    def test_fixture_samples_are_current(self):
        samples = generator.build_samples()
        self.assertEqual([c["name"] for c in FIXTURE["cases"]], [s["name"] for s in samples])
        for case, sample in zip(FIXTURE["cases"], samples):
            self.assertEqual(base64.b64decode(case["base64"]), sample["bytes"], case["name"])
        self.assertEqual(FIXTURE["feature_dim"], pe_features.FEATURE_DIM)
        self.assertEqual(FIXTURE["model"], MODEL["name"])

    def test_python_extractor_matches_reference_vectors_and_scores(self):
        for case in FIXTURE["cases"]:
            raw = pe_features.raw_features(base64.b64decode(case["base64"]))
            self.assertEqual(raw is not None, case["scoreable"], case["name"])
            if raw is None:
                continue
            vector = pe_features.vectorize(raw)
            bad = [pe_features.FEATURE_NAMES[i] for i, (a, b) in enumerate(zip(vector, case["features"])) if not close(a, b)]
            self.assertEqual(bad, [], case["name"])
            self.assertAlmostEqual(pe_features.score_gbdt(MODEL, vector), case["score"], delta=1e-9)

    @unittest.skipUnless(HAVE_REFERENCE, "numpy and pefile are needed for the EMBER2024 reference extractor")
    def test_reference_extractor_reproduces_fixture(self):
        self.assertEqual(json.loads(generator.render()), FIXTURE)


@unittest.skipUnless(os.name == "nt" and HAVE_REFERENCE and shutil.which("node"),
                     "needs Windows system files, numpy, pefile and Node.js")
class SystemFileParityTests(unittest.TestCase):
    def test_reference_python_and_javascript_agree_on_real_benign_pe_files(self):
        from ml.ember_reference import reference_raw_features

        paths = [p for p in SYSTEM_FILES if Path(p).is_file()]
        self.assertGreaterEqual(len(paths), 6)
        js = subprocess.run(["node", "--input-type=module", "-e", JS_RUNNER, str(ROOT / "web/src/lib")],
                            input=json.dumps(paths), capture_output=True, text=True, check=True, timeout=600)
        js_results = json.loads(js.stdout)
        for path in paths:
            data = Path(path).read_bytes()
            reference = reference_raw_features(data)
            self.assertEqual(reference["general"]["is_pe"], 1, path)
            expected = pe_features.vectorize(reference)
            python = pe_features.vectorize(pe_features.raw_features(data))
            browser = js_results[path]
            self.assertIsNotNone(browser, path)
            for name, a, b, c in zip(pe_features.FEATURE_NAMES, expected, python, browser["features"]):
                self.assertTrue(close(a, b) and close(a, c), f"{path} {name}: reference {a} python {b} js {c}")
            self.assertAlmostEqual(pe_features.score_gbdt(MODEL, python), browser["score"], delta=1e-9)


class PeExtractorUnitTests(unittest.TestCase):
    def test_non_pe_and_truncated_headers_are_not_scored(self):
        self.assertIsNone(pe_features.raw_features(b""))
        self.assertIsNone(pe_features.raw_features(b"MZ" + b"\0" * 100))
        good = base64.b64decode(FIXTURE["cases"][0]["base64"])
        self.assertIsNotNone(pe_features.raw_features(good))
        self.assertIsNone(pe_features.raw_features(good[:0x80 + 24 + 50]))  # optional header cut short
        broken = bytearray(good)
        broken[0x80 + 24:0x80 + 26] = b"\x07\x01"  # unknown optional-header magic
        self.assertIsNone(pe_features.raw_features(bytes(broken)))

    def test_byte_entropy_rows_and_string_counts(self):
        self.assertEqual(sum(pe_features.byte_entropy_histogram(b"\0" * 100)), 100)
        self.assertEqual(pe_features.byte_entropy_histogram(b"\0" * 100)[0], 100)
        uniform = bytes(range(256)) * 16  # 4096 bytes: windows at 0, 1024, 2048, every nibble equally common
        histogram = pe_features.byte_entropy_histogram(uniform)
        self.assertEqual(sum(histogram[15 * 16:]), 3 * 2048)
        strings = pe_features.string_features(b"\0abcd\0hello world\0https://x.test/\0")
        self.assertEqual(strings["numstrings"], 2)
        self.assertEqual(strings["string_counts"], {"https://": 1, "url": 1})

    def test_python_inference_scores_pe_and_abstains_otherwise(self):
        from ml import inference

        case = FIXTURE["cases"][0]
        result = inference.score_pe(base64.b64decode(case["base64"]))
        self.assertEqual(result["band"], case["band"])
        self.assertEqual(result["version"], MODEL["name"])
        self.assertIsNone(inference.score_pe(b"plain text"))

    def test_model_is_small_and_thresholds_are_ordered(self):
        self.assertLess((ROOT / "ml/models/pe-static-v1.json").stat().st_size, 4 * 1024 * 1024)
        self.assertLessEqual(MODEL["thresholds"]["elevated"], MODEL["thresholds"]["high"])
        self.assertEqual(MODEL["feature_names"], pe_features.FEATURE_NAMES)
        self.assertLessEqual(MODEL["metrics"]["at_high_threshold"]["false_positive_rate"], 0.02)


if __name__ == "__main__":
    unittest.main()
