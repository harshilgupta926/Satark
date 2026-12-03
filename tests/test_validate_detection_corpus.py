from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from scripts.validate_detection_corpus import validate_manifest


class DetectionCorpusManifestTests(unittest.TestCase):
    def _fixture(self, root: Path):
        benign = root / "benign.bin"
        malicious = root / "malicious.apk"
        benign.write_bytes(b"benign fixture")
        malicious.write_bytes(b"labelled malware fixture")
        manifest = {
            "schema_version": 1,
            "dataset_name": "Independent research set",
            "dataset_version": "2026-12",
            "source_url": "https://example.org/dataset",
            "terms_url": "https://example.org/terms",
            "license_or_terms": "Research use under source terms; redistribution not authorized",
            "acquisition_date": "2026-12-01T12:00:00Z",
            "labeling_method": "Independent dual-review with adjudication",
            "labeler": "External research group",
            "split_method": "external_holdout",
            "training_overlap_reviewed": True,
            "independent_labels": True,
            "samples": [
                {"path": "benign.bin", "label": "benign", "file_type": "unknown", "sha256": hashlib.sha256(benign.read_bytes()).hexdigest()},
                {"path": "malicious.apk", "label": "malicious", "file_type": "APK", "sha256": hashlib.sha256(malicious.read_bytes()).hexdigest()},
            ],
        }
        path = root / "manifest.json"
        path.write_text(json.dumps(manifest), encoding="utf-8")
        return path, manifest

    def test_validates_hashes_provenance_and_label_balance(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest, _ = self._fixture(root)
            report = validate_manifest(root, manifest)
        self.assertEqual(report["result"], "PASS_PROVENANCE_AND_INTEGRITY_ONLY")
        self.assertEqual(report["sample_count"], 2)
        self.assertEqual(report["label_counts"], {"benign": 1, "malicious": 1})
        self.assertEqual(len(report["manifest_sha256"]), 64)

    def test_rejects_hash_mismatch(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest, data = self._fixture(root)
            data["samples"][0]["sha256"] = "0" * 64
            manifest.write_text(json.dumps(data), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                validate_manifest(root, manifest)

    def test_rejects_missing_independent_label_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest, data = self._fixture(root)
            data["independent_labels"] = False
            manifest.write_text(json.dumps(data), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "independent_labels"):
                validate_manifest(root, manifest)

    def test_rejects_duplicate_content(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest, data = self._fixture(root)
            data["samples"][1]["sha256"] = data["samples"][0]["sha256"]
            manifest.write_text(json.dumps(data), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "duplicates"):
                validate_manifest(root, manifest)


if __name__ == "__main__":
    unittest.main()
