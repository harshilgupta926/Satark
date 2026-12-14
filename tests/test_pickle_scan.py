"""Tests for the static pickle / ML model scanner (file_guard/pickle_scan.py).

Fixtures are built by tests/fixtures/pickle/build_fixtures.py by *serialising* only; nothing in
these tests ever unpickles or loads a fixture. The same manifest drives web/tests/pickle-guard.test.mjs.
"""
import gzip
import io
import json
import os
import pickle
import sys
import unittest
import zipfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from file_guard import pickle_scan  # noqa: E402
from file_guard.pickle_scan import classify_import, inspect_pickle_file  # noqa: E402

FIXTURES = ROOT / "web" / "tests" / "fixtures" / "pickle"
MANIFEST = json.loads((FIXTURES / "manifest.json").read_text(encoding="utf-8"))
SEVERITIES = {"high", "medium", "low", "info"}


class EvilReduce:
    """Pickling this records a reference to os.system; it never calls it."""

    def __reduce__(self):
        return (os.system, ("echo test",))


def check_expectation(test, result, expect):
    codes = [f["code"] for f in result["findings"]]
    test.assertEqual(result["kind"], expect.get("kind"))
    for f in result["findings"]:
        test.assertEqual(set(f), {"code", "severity", "detail"})
        test.assertIn(f["severity"], SEVERITIES)
        test.assertTrue(f["detail"])
    if expect.get("kind") is None:
        test.assertEqual(result["findings"], [])
        return
    details = result["details"]
    test.assertFalse(details["executed"])
    for code in expect.get("codes", []):
        test.assertIn(code, codes)
    for code in expect.get("absent", []):
        test.assertNotIn(code, codes)
    if expect.get("clean"):
        test.assertEqual([c for c in codes if c != "PICKLE_FILE"], [], result["findings"])
        test.assertTrue(details["contains_pickle"])
    dangerous = {i["full"] for i in details["imports"] if i["risk"] == "dangerous"}
    if "dangerous_any" in expect:
        test.assertTrue(dangerous & set(expect["dangerous_any"]), dangerous)
    for name in expect.get("dangerous_all", []):
        test.assertIn(name, dangerous)
    if "hidden_imports" in expect:
        test.assertEqual(details["hidden_imports"], expect["hidden_imports"])
    for code, severity in expect.get("severity", {}).items():
        test.assertIn(severity, [f["severity"] for f in result["findings"] if f["code"] == code])
    if expect.get("no_pickle"):
        test.assertFalse(details["contains_pickle"])
    if "container_verified" in expect:
        test.assertEqual(details["container_verified"], expect["container_verified"])


class ManifestFixtureTests(unittest.TestCase):
    def test_every_fixture_matches_its_expectation(self):
        self.assertGreaterEqual(len(MANIFEST), 40)
        for case in MANIFEST:
            with self.subTest(case=case["name"]):
                data = (FIXTURES / case["file"]).read_bytes()
                expect = case["expect"].get("py", case["expect"])
                check_expectation(self, inspect_pickle_file(data, case["filename"]), expect)

    def test_scanning_never_unpickles_or_loads(self):
        def boom(*_a, **_k):
            raise AssertionError("the scanner must never load a pickle")

        patches = [mock.patch.object(pickle, name, boom) for name in ("load", "loads", "Unpickler")]
        import _pickle
        patches += [mock.patch.object(_pickle, name, boom) for name in ("load", "loads", "Unpickler")]
        with mock.patch("os.system", boom):
            for p in patches:
                p.start()
            try:
                for case in MANIFEST:
                    inspect_pickle_file((FIXTURES / case["file"]).read_bytes(), case["filename"])
            finally:
                for p in patches:
                    p.stop()

    def test_named_modules_are_never_imported(self):
        data = b"\x80\x02csatark_never_imported_pkg.evil\nThing\n)\x81."
        result = inspect_pickle_file(data, "model.pkl")
        self.assertIn("satark_never_imported_pkg.evil.Thing", {i["full"] for i in result["details"]["imports"]})
        self.assertNotIn("satark_never_imported_pkg", sys.modules)


class LiveSerialisedSamples(unittest.TestCase):
    def test_reduce_to_os_system_is_dangerous_in_all_protocols(self):
        for protocol in range(0, pickle.HIGHEST_PROTOCOL + 1):
            with self.subTest(protocol=protocol):
                data = pickle.dumps(EvilReduce(), protocol=protocol)
                result = inspect_pickle_file(data, "weights.pkl")
                high = [f for f in result["findings"] if f["code"] == "PICKLE_DANGEROUS_IMPORT"]
                self.assertEqual(high[0]["severity"], "high")
                self.assertEqual(result["details"]["opcode_counts"]["REDUCE"], 1)

    def test_malicious_torch_zip_is_found_in_data_pkl(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("checkpoint/data.pkl", pickle.dumps(EvilReduce(), protocol=2))
            z.writestr("checkpoint/version", "3\n")
        result = inspect_pickle_file(buf.getvalue(), "model.ckpt")
        self.assertEqual(result["kind"], "PyTorch model checkpoint (ZIP)")
        self.assertIn("PICKLE_DANGEROUS_IMPORT", [f["code"] for f in result["findings"]])
        self.assertEqual(result["details"]["members_inspected"], ["checkpoint/data.pkl"])

    def test_zip_without_pickles_is_not_a_pickle(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("readme.txt", "hi")
        self.assertIsNone(inspect_pickle_file(buf.getvalue(), "docs.zip")["kind"])

    def test_gzip_is_only_opened_for_pickle_names(self):
        data = gzip.compress(pickle.dumps(EvilReduce(), protocol=4), mtime=0)
        self.assertIsNone(inspect_pickle_file(data, "logs.gz")["kind"])
        self.assertIn("PICKLE_DANGEROUS_IMPORT",
                      [f["code"] for f in inspect_pickle_file(data, "model.pkl.gz")["findings"]])

    def test_empty_and_non_bytes_input(self):
        self.assertIsNone(inspect_pickle_file(b"", "x.pkl")["kind"])
        self.assertIsNone(inspect_pickle_file(None, "x.pkl")["kind"])


class ClassificationTests(unittest.TestCase):
    def test_classification_table(self):
        cases = {
            ("os", "system"): "dangerous", ("posix", "system"): "dangerous", ("nt", "system"): "dangerous",
            ("subprocess", "Popen"): "dangerous", ("builtins", "eval"): "dangerous", ("__builtin__", "exec"): "dangerous",
            ("builtins", "getattr"): "dangerous", ("socket", "socket"): "dangerous", ("runpy", "_run_code"): "dangerous",
            ("pickle", "loads"): "dangerous", ("_pickle", "loads"): "dangerous", ("marshal", "loads"): "dangerous",
            ("types", "CodeType"): "dangerous", ("torch.hub", "load"): "dangerous", ("torch", "load"): "dangerous",
            ("numpy", "load"): "dangerous", ("webbrowser", "open"): "dangerous", ("ctypes", "CDLL"): "dangerous",
            ("importlib", "import_module"): "dangerous", ("shutil", "rmtree"): "dangerous", ("sys", "exit"): "dangerous",
            ("builtins", "object.__subclasses__"): "dangerous", ("operator", "attrgetter"): "dangerous",
            ("collections", "OrderedDict"): "safe", ("torch._utils", "_rebuild_tensor_v2"): "safe",
            ("torch._utils", "_rebuild_parameter"): "safe", ("torch", "FloatStorage"): "safe", ("torch", "float32"): "safe",
            ("numpy.core.multiarray", "_reconstruct"): "safe", ("numpy", "dtype"): "safe", ("numpy", "ndarray"): "safe",
            ("_codecs", "encode"): "safe", ("copy_reg", "_reconstructor"): "safe", ("builtins", "set"): "safe",
            ("sklearn.linear_model", "LinearRegression"): "library", ("torch.nn.modules.linear", "Linear"): "library",
            ("functools", "partial"): "library", ("my_pkg", "Model"): "unknown", ("builtins", "type"): "unknown",
            ("ossify", "x"): "unknown",
        }
        for (module, name), risk in cases.items():
            with self.subTest(module=module, name=name):
                self.assertEqual(classify_import(module, name)["risk"], risk)


class LimitTests(unittest.TestCase):
    def test_oversize_input_is_reported_not_inspected(self):
        with mock.patch.object(pickle_scan, "MAX_INSPECT_BYTES", 16):
            result = inspect_pickle_file(pickle.dumps(list(range(50)), protocol=4), "big.pkl")
        self.assertIn("PICKLE_NOT_INSPECTED", [f["code"] for f in result["findings"]])

    def test_op_limit_stops_walk_and_reports_it(self):
        with mock.patch.object(pickle_scan, "MAX_OPS", 10):
            result = inspect_pickle_file(pickle.dumps(list(range(100)), protocol=0), "list.pkl")
        self.assertIn("PICKLE_NOT_INSPECTED", [f["code"] for f in result["findings"]])

    def test_deep_marks_are_bounded(self):
        with mock.patch.object(pickle_scan, "MAX_MARK_DEPTH", 50):
            result = inspect_pickle_file(b"\x80\x02" + b"(" * 200 + b".", "deep.pkl")
        self.assertIn("PICKLE_NOT_INSPECTED", [f["code"] for f in result["findings"]])

    def test_huge_declared_length_is_malformed_not_allocated(self):
        data = b"\x80\x04\x8e" + (2 ** 62).to_bytes(8, "little") + b"."
        result = inspect_pickle_file(data, "x.pkl")
        self.assertIn("PICKLE_MALFORMED", [f["code"] for f in result["findings"]])


if __name__ == "__main__":
    unittest.main()
