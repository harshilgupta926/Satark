"""Score a seeded corpus with the Python inference module and with the browser's JavaScript module and require
identical results. Replaces reliance on a tiny golden fixture: any divergence in tokenisation, thresholds or input
validation shows up here."""
import json
import random
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NODE = shutil.which("node")

JS = """
import { scoreHost, scoreMessage, scorePdf, scoreImage, scoreUrl } from %r;
import { readFileSync } from 'node:fs';
const c = JSON.parse(readFileSync(0, 'utf8'));
const pick = (r) => (r ? { score: r.score, band: r.band, model: r.model ?? null, version: r.version ?? null } : null);
console.log(JSON.stringify({
  hosts: c.hosts.map((h) => pick(scoreHost(h))),
  urls: c.urls.map((u) => pick(scoreUrl(u))),
  messages: c.messages.map((m) => pick(scoreMessage(m))),
  pdfs: c.pdfs.map((s) => pick(scorePdf(s))),
  images: c.images.map((s) => pick(scoreImage(s))),
}));
""" % (ROOT / "web/src/lib/learned-models.mjs").as_uri()


def corpus():
    rnd = random.Random(20261206)
    alpha = "abcdefghijklmnopqrstuvwxyz0123456789-"
    tlds = ["com", "net", "org", "xyz", "top", "co.uk", "io", "ru", "in", "info"]
    hosts = ["google.com", "WWW.Example.COM.", "192.168.0.1", "xn--80ak6aa92e.com", "", "bad host", "a_b.example", "ünicode.com", "x" * 260 + ".com"]
    for _ in range(300):
        label = "".join(rnd.choice(alpha) for _ in range(rnd.randint(1, 24))).strip("-") or "a"
        sub = ".".join("".join(rnd.choice(alpha) for _ in range(rnd.randint(1, 9))) for _ in range(rnd.randint(0, 3)))
        hosts.append(".".join(x for x in (sub, label, rnd.choice(tlds)) if x))
    words = ["verify", "account", "free", "prize", "winner", "URGENT", "click", "meeting", "lunch", "invoice", "bank",
             "password", "£500", "$20", "http://a.example/x", "www.b.example", "09061701461", "ok", "tomorrow", "名前", "😀", "İstanbul"]
    messages = ["", "   ", "hi", "A" * 40, "ÇA VA? " * 8]
    for _ in range(300):
        n = rnd.choice([3, 8, 20, 60, 120])  # spans the 300-character SMS/e-mail routing boundary
        messages.append(" ".join(rnd.choice(words) for _ in range(n)))
    messages.append("x" * 299)
    messages.append("x" * 300)
    messages.append("y" * 3500)
    pdf_keys = ["pdfsizeKb", "pages", "isEncrypted", "obj", "endobj", "stream", "endstream", "xref", "trailer", "startxref",
                "objstm", "js", "javascript", "aa", "openaction", "acroform", "jbig2", "richmedia", "launch", "embeddedfile", "xfa"]
    pdfs = []
    for _ in range(200):
        s = {k: rnd.choice([0, 0, 0, 1, 2, 5]) for k in pdf_keys}
        s.update(pdfsizeKb=rnd.choice([3.5, 12, 80, 400, 2000]), pages=rnd.choice([-1, 0, 1, 3, 20]), obj=rnd.randint(0, 800))
        s["endobj"] = s["obj"] + rnd.choice([0, 0, 0, 3]); s["stream"] = rnd.randint(0, 200); s["endstream"] = s["stream"] + rnd.choice([0, 0, 4])
        pdfs.append(s)
    images = []
    for _ in range(200):
        images.append({"width": rnd.choice([320, 512, 1024, 1920, 2048, 4096]), "height": rnd.choice([320, 512, 1024, 1080, 2048]),
                       "elaMean": rnd.uniform(0, 20), "elaStd": rnd.uniform(0, 20), "elaHighRatio": rnd.random() * 0.5,
                       "lapMean": rnd.uniform(0, 80), "lapStd": rnd.uniform(0, 80), "flatRatio": rnd.random(), "satMean": rnd.random()})
    images.append({"width": 0, "height": 10, "elaMean": 1, "elaStd": 1, "elaHighRatio": 0, "lapMean": 1, "lapStd": 1, "flatRatio": 0, "satMean": 0})
    images.append({"width": 10, "height": 10, "elaMean": 999, "elaStd": 1, "elaHighRatio": 0, "lapMean": 1, "lapStd": 1, "flatRatio": 0, "satMean": 0})
    images.append({"width": True, "height": 10, "elaMean": 1, "elaStd": 1, "elaHighRatio": 0, "lapMean": 1, "lapStd": 1, "flatRatio": 0, "satMean": 0})
    images.append({"width": 10, "height": 10, "elaMean": True, "elaStd": 1, "elaHighRatio": 0, "lapMean": 1, "lapStd": 1, "flatRatio": 0, "satMean": 0})
    urls = ["", "bad url", "example.com", "https://www.bbc.co.uk/news/world-123456", "HTTP://User:Pw@Host.Example:8080/A/B?x=1#frag",
            "http://[::1]/x", "http://[bad/x", "https://example.com/%zz%41%e2%82%ac?q=%41%zz&k%65y=v+w&&=&a",
            "https://exämple.com/x", "https://example.com/ünïcode/路径?名=値", "https://example.com//double//slash/",
            "https://example.com/a.PHP", "https://example.com/file.tar.gz", "https://example.com/x?redirect=https%3A%2F%2Fevil.top",
            "https://example.com/x?email=a%40b.com", "https://example.com/" + "a" * 300, "example.com/a://b", "ftp://files.example.org/pub/x.zip",
            "https://example.com/?" + "&".join(f"p{i}=v{i}" for i in range(12)), "https://example.com/abcdef0123456789abcd/123456789",
            "https://example.com/login.verify-account.com/index.html", "https://ex.com\t/tab\n/newline", "  https://padded.example/x  ",
            "https://example.com/x?K%C3%A9y=1&KEY=2&_ok=3&9bad=4", "https://a..b.com/x", "https://-bad.com/x", "https://example.com:99999/x"]
    segs = ["login", "verify", "account", "wp-content", "index.php", "news", "2024", "a1b2c3d4e5f6a7b8c9", "%7Euser", "update", "secure", "img.png"]
    keys = ["id", "token", "redirect", "email", "q", "session", "u", "url"]
    vals = ["1", "abc", "https://x.top/y", "a@b.com", "%2F%2Fx", "+plus+"]
    for _ in range(400):
        host = hosts[rnd.randrange(len(hosts))]
        path = "/".join(rnd.choice(segs) for _ in range(rnd.randint(0, 5)))
        query = "&".join(f"{rnd.choice(keys)}={rnd.choice(vals)}" for _ in range(rnd.randint(0, 4)))
        scheme = rnd.choice(["https://", "http://", ""])
        urls.append(scheme + host + ("/" + path if path or rnd.random() < 0.5 else "") + ("?" + query if query else ""))
    return {"hosts": hosts, "urls": urls, "messages": messages, "pdfs": pdfs, "images": images}


@unittest.skipUnless(NODE, "node is required for the cross-platform comparison")
class CrossPlatformInference(unittest.TestCase):
    def test_python_and_javascript_agree_on_a_seeded_corpus(self):
        from ml import inference as py
        data = corpus()
        out = subprocess.run([NODE, "--input-type=module", "-e", JS], input=json.dumps(data), capture_output=True, text=True, check=True, timeout=120)
        js = json.loads(out.stdout)
        expect = {
            "hosts": [py.score_host(h) for h in data["hosts"]],
            "urls": [py.score_url(u) for u in data["urls"]],
            "messages": [py.score_message(m) for m in data["messages"]],
            "pdfs": [py.score_pdf(s) for s in data["pdfs"]],
            "images": [py.score_image(s) for s in data["images"]],
        }
        compared = {group: 0 for group in expect}
        for group, results in expect.items():
            self.assertEqual(len(results), len(js[group]))
            for i, (p, j) in enumerate(zip(results, js[group])):
                label = f"{group}[{i}] {data[group][i]!r:.80}"
                if p is None or j is None:
                    self.assertIsNone(p, label); self.assertIsNone(j, label)
                    continue
                self.assertAlmostEqual(p["score"], j["score"], places=9, msg=label)
                self.assertEqual(p["band"], j["band"], label)
                if j["model"] is not None:
                    self.assertEqual(p["model"], j["model"], label)
                if j["version"] is not None:
                    self.assertEqual(p["version"], j["version"], label)
                compared[group] += 1
        # Image inference is withheld, so both platforms must return None for every image; the active models must
        # actually be compared on (nearly) the whole corpus rather than skipped.
        self.assertEqual(compared["images"], 0)
        self.assertGreater(compared["hosts"], 250)
        self.assertGreater(compared["urls"], 350)
        self.assertGreater(compared["messages"], 290)
        self.assertEqual(compared["pdfs"], len(data["pdfs"]))

    def test_image_inference_remains_withheld_while_url_and_sms_models_are_active(self):
        from ml.inference import score_host, score_image, score_message
        valid = {"width": 128, "height": 128, "elaMean": 3, "elaStd": 4, "elaHighRatio": 0.03,
                 "lapMean": 10, "lapStd": 12, "flatRatio": 0.4, "satMean": 0.5}
        self.assertIsNone(score_image(valid))
        self.assertIsNone(score_image({**valid, "width": True}))
        self.assertIsNotNone(score_host("example.com"))
        self.assertIsNone(score_host("bad host"))
        self.assertIsNotNone(score_message("Verify your account password now"))
        self.assertIsNone(score_message("   "))

    def test_versions_and_thresholds_are_published(self):
        from ml import inference as py
        for kind, name in py.model_versions().items():
            self.assertRegex(name, r"^satark-[a-z0-9-]+-v[0-9]+$")
            thresholds = py.load_model(kind)["thresholds"]
            self.assertLessEqual(thresholds["elevated"], thresholds["high"])


if __name__ == "__main__":
    unittest.main()
