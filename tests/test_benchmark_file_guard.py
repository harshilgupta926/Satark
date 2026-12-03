from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from scripts.benchmark_file_guard import benchmark


class FileGuardBenchmarkTests(unittest.TestCase):
    def test_benchmark_reports_hashes_metrics_and_environment_without_content(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "sample.pdf").write_bytes(b"%PDF-1.7\n" + b"x" * 128)
            (root / "unknown.bin").write_bytes(b"SATARK-UNKNOWN")
            report = benchmark(root, repeats=2, max_files=10)

        self.assertEqual(report["schema_version"], 1)
        self.assertEqual(report["summary"]["files_scanned"], 2)
        self.assertEqual(report["summary"]["files_skipped"], 0)
        self.assertIn("PDF", report["by_detected_type"])
        self.assertEqual(len(report["files"][0]["sha256"]), 64)
        self.assertIn("wall_ms_median", report["files"][0])
        self.assertIn("python_peak_allocated_bytes_max", report["files"][0])
        self.assertNotIn("content", report["files"][0])
        self.assertEqual(report["method"]["network"], "none")

    def test_benchmark_rejects_invalid_repeat_count(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ValueError):
                benchmark(Path(directory), repeats=0)

    def test_benchmark_rejects_a_file_as_sample_root(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "not-a-directory"
            path.write_text("x", encoding="utf-8")
            with self.assertRaises(ValueError):
                benchmark(path)


if __name__ == "__main__":
    unittest.main()
