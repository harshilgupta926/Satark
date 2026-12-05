import ast
import csv
import json
import re
import unittest
from collections import Counter
from pathlib import Path

from ml.datasets.download_zenodo_email import sanitize
from ml.datasets.prepare_uci import hostname


ROOT = Path(__file__).resolve().parents[1]


class DatasetPreparationTests(unittest.TestCase):
    def test_all_dataset_pipeline_scripts_parse(self):
        for script in (ROOT / "ml" / "datasets").glob("*.py"):
            with self.subTest(script=script.name):
                ast.parse(script.read_text(encoding="utf-8"), filename=str(script))

    def test_url_host_normalization_is_offline_and_rejects_invalid_inputs(self):
        self.assertEqual(hostname("https://WWW.Example.com/path?q=1"), "example.com")
        self.assertEqual(hostname("example.org"), "example.org")
        self.assertIsNone(hostname(""))
        self.assertIsNone(hostname("not a valid host !"))
        self.assertEqual(hostname("https://WWW.Example.com./path"), "example.com")
        self.assertEqual(hostname("https://bücher.example/path"), "xn--bcher-kva.example")
        self.assertEqual(hostname("http://192.0.2.10:8080/a"), "192.0.2.10")
        self.assertEqual(hostname("http://[2001:db8::1]/a"), "2001:db8::1")
        self.assertIsNone(hostname("http://999.999.999.999/"))
        self.assertIsNone(hostname("http://example..com/"))
        self.assertIsNone(hostname("http://-bad.example/"))
        self.assertIsNone(hostname("http://bad-.example/"))
        self.assertIsNone(hostname("http://example.com:99999/"))

    def test_image_corpus_dimension_guard_rejects_tiny_and_decompression_bomb_sizes(self):
        from ml.datasets.image_safety import MAX_IMAGE_PIXELS, safe_image_dimensions

        self.assertTrue(safe_image_dimensions(128, 128))
        self.assertTrue(safe_image_dimensions(4000, 4000))
        self.assertFalse(safe_image_dimensions(31, 128))
        self.assertFalse(safe_image_dimensions(128, 31))
        self.assertFalse(safe_image_dimensions(8192, 8192))
        self.assertFalse(safe_image_dimensions(0, 128))
        self.assertFalse(safe_image_dimensions(-1, 128))
        self.assertEqual(MAX_IMAGE_PIXELS, 16_000_000)

    def test_email_sanitizer_neutralizes_links_and_personal_identifiers(self):
        text, counts = sanitize(
            "Contact jane@example.com at +1 (212) 555-0199 or 8.8.8.8; "
            "verify at https://bank-login.example/path"
        )
        self.assertNotIn("jane@example.com", text)
        self.assertNotIn("+1 (212) 555-0199", text)
        self.assertNotIn("8.8.8.8", text)
        self.assertNotIn("https://bank-login.example", text)
        self.assertIn("https://redacted.invalid", text)
        self.assertEqual(counts, {"urls": 1, "emails": 1, "phones": 1, "ips": 1})

    def test_committed_sms_dataset_has_expected_labels_and_no_active_links(self):
        path = ROOT / "ml" / "datasets" / "raw" / "uci_sms_spam_collection.tsv"
        counts = Counter()
        lines = path.read_text(encoding="utf-8").splitlines()
        for line in lines:
            label, sep, message = line.partition("\t")
            self.assertTrue(sep)
            self.assertIn(label, {"ham", "spam"})
            self.assertTrue(message.strip())
            counts[label] += 1
            self.assertIsNone(re.search(r"https?://(?!redacted\.invalid)", message, re.I))
            self.assertIsNone(re.search(r"https?://https?://", message, re.I))
            email_values = re.findall(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", message, re.I)
            self.assertTrue(set(email_values).issubset({"redacted@example.invalid"}))
            self.assertIsNone(re.search(r"(?<!\w)(?:\+?\d[\d\s().-]{7,}\d)(?!\w)", message))
        self.assertEqual(len(lines), 5574)
        self.assertEqual(counts, {"ham": 4827, "spam": 747})

    def test_committed_pdf_feature_dataset_has_unique_rows_and_expected_classes(self):
        path = ROOT / "ml" / "datasets" / "raw" / "PDFMalware2022.csv"
        counts = Counter()
        names = set()
        with path.open(encoding="utf-8", newline="") as handle:
            for row in csv.DictReader(handle):
                self.assertIn(row["Class"], {"Malicious", "Benign"})
                self.assertNotIn(row["File name"], names)
                names.add(row["File name"])
                counts[row["Class"]] += 1
        self.assertEqual(len(names), 10025)
        self.assertEqual(counts, {"Malicious": 5557, "Benign": 4468})

    def test_pdf_catalogue_matches_the_sanitized_committed_corpus(self):
        catalogue = json.loads((ROOT / "ml" / "datasets" / "catalog.json").read_text(encoding="utf-8"))
        source = next(item for item in catalogue["sources"] if item["id"] == "cic-evasive-pdfmal-2022")
        self.assertEqual(source["samples"], 10025)
        self.assertIn("10,025 labelled feature rows", source["notes"])
        self.assertNotIn("10,026-row", source["notes"])


if __name__ == "__main__":
    unittest.main()
