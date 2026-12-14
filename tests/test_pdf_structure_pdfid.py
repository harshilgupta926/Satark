"""Check the browser's PDFiD-style keyword counts (web/src/lib/pdf-structure.mjs) against Didier Stevens' pdfid.py.

The test PDFs are built at test time: the hand-written fixtures in web/tests/fixtures/pdf-structure-fixtures.mjs
(benign files plus structure-only "suspicious" ones with app.alert('test') scripts, a launch of a missing file name,
a few bytes of embedded text, hex-obfuscated names and an object stream) and a seeded set of keyword soup that
exercises the tokenizer's edge cases. The pdfid comparison is skipped when pdfid is not installed.
"""
import importlib
import json
import random
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NODE = shutil.which("node")

JS = """
import { writeFileSync, readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { pdfStructureFixtures } from %r;
import { pdfidCounts, inspectPdfStructure } from %r;
const dir = process.argv[1];
const fixtures = {};
for (const [name, bytes] of Object.entries(pdfStructureFixtures())) {
  writeFileSync(join(dir, name), bytes);
  fixtures[name] = await inspectPdfStructure(bytes);
}
const counts = {};
for (const name of readdirSync(dir)) counts[name] = pdfidCounts(new Uint8Array(readFileSync(join(dir, name)))).keywords;
console.log(JSON.stringify({ fixtures, counts }));
""" % (
    (ROOT / "web/tests/fixtures/pdf-structure-fixtures.mjs").as_uri(),
    (ROOT / "web/src/lib/pdf-structure.mjs").as_uri(),
)

TOKENS = [b"/JS", b"/J#53", b"/J#5", b"/JavaScript", b"/Ja#76aScript", b"obj", b"endobj", b"stream", b"endstream",
          b"/Colors", b" 99999999", b" 16777217", b"/Page", b"/Pages", b"#41", b"/#", b"/AA", b"/OpenAction",
          b"/O#70enAction", b"/Launch", b"\r", b"\n", b" ", b"(", b")", b"<<", b">>", b"/", b"//JS", b"xref",
          b"trailer", b"startxref", b"%PDF-1.4", b"#", b"/EmbeddedFile", b"/XFA", b"/ObjStm", b"/Encrypt",
          b"/AcroForm", b"/RichMedia", b"/JBIG2Decode", b"/URI"]


def load_pdfid():
    for name in ("pdfid", "pdfid.pdfid"):
        try:
            module = importlib.import_module(name)
        except ImportError:
            continue
        if hasattr(module, "PDFiD"):
            return module
    return None


PDFID = load_pdfid()


def write_soup(directory, count=40):
    rnd = random.Random(20261213)
    for i in range(count):
        junk = bytes(rnd.randrange(256) for _ in range(rnd.randrange(30))) if i % 5 == 0 else b""
        header = b"%PDF-1." + str(rnd.randrange(8)).encode() + (b"\n" if i % 7 else b"")
        body = b"".join(rnd.choice(TOKENS) + (bytes([rnd.randrange(256)]) if rnd.random() < 0.2 else b"")
                        for _ in range(rnd.randrange(5, 400)))
        (directory / f"soup-{i:02d}.pdf").write_bytes(junk + header + body)


def pdfid_counts(path):
    xml = PDFID.PDFiD(str(path))
    return {node.getAttribute("Name"): (int(node.getAttribute("Count")), int(node.getAttribute("HexcodeCount") or 0))
            for node in xml.getElementsByTagName("Keyword")}


@unittest.skipUnless(NODE, "node is not installed")
class PdfStructureTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.dir = Path(cls.tmp.name)
        write_soup(cls.dir)
        shutil.copy(ROOT / "web/tests/synthetic-scanned.pdf", cls.dir / "synthetic-scanned.pdf")
        out = subprocess.run([NODE, "--input-type=module", "-e", JS, str(cls.dir)], capture_output=True, text=True,
                             timeout=120, check=True)
        data = json.loads(out.stdout)
        cls.fixtures = data["fixtures"]
        cls.counts = {name: {k["name"]: (k["count"], k["obfuscated"]) for k in keywords}
                      for name, keywords in data["counts"].items()}

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_at_least_ten_pdfs(self):
        self.assertGreaterEqual(len(self.fixtures), 10)

    def test_scripts_launches_and_links_are_extracted(self):
        f = self.fixtures
        for name in ("openaction-js.pdf", "js-stream-flate.pdf", "js-hex-obfuscated.pdf", "objstm-js-uri.pdf",
                     "junk-before-header.pdf", "damaged-flate.pdf"):
            self.assertTrue(any("app.alert('test')" in s["text"] for s in f[name]["scripts"]), name)
        self.assertEqual(f["benign-text.pdf"]["scripts"], [])
        targets = [t["text"] for t in f["launch-missing-file.pdf"]["launches"][0]["targets"]]
        self.assertIn("satark-test-missing-file.txt", targets)
        self.assertEqual([u["uri"] for u in f["objstm-js-uri.pdf"]["uris"]], ["http://192.168.10.20/login"])
        self.assertIn("\\u202e", f["case-and-escapes.pdf"]["scripts"][0]["text"])
        # Obfuscated names are counted and reported separately.
        self.assertEqual(self.counts["js-hex-obfuscated.pdf"]["/JS"], (1, 1))

    @unittest.skipUnless(PDFID, "pdfid is not installed")
    def test_counts_match_pdfid(self):
        names = sorted(self.counts)
        self.assertGreaterEqual(len(names), 50)
        for name in names:
            with self.subTest(pdf=name):
                self.assertEqual(self.counts[name], pdfid_counts(self.dir / name))

    @unittest.skipUnless(PDFID, "pdfid is not installed")
    def test_js_counts_match_pdfid(self):
        for name in self.fixtures:
            reference = pdfid_counts(self.dir / name)
            for keyword in ("/JS", "/JavaScript"):
                self.assertEqual(self.counts[name][keyword], reference[keyword], (name, keyword))


if __name__ == "__main__":
    unittest.main()
