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
    from ml.image_features import FEATURE_NAMES
    images = []
    irnd = random.Random(20261213)  # separate stream so the URL corpus below is unchanged
    for _ in range(200):  # feature vectors spanning and exceeding the realistic ranges
        images.append([irnd.choice([0.0, irnd.random(), irnd.uniform(0, 3), irnd.uniform(0, 400)]) for _ in FEATURE_NAMES])
    images.append([0.1] * (len(FEATURE_NAMES) - 1))
    images.append([0.1] * (len(FEATURE_NAMES) - 1) + [None])
    images.append([0.1] * (len(FEATURE_NAMES) - 1) + [True])
    images.append("not features")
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
        # Every active model must actually be compared on (nearly) the whole corpus rather than skipped.
        self.assertEqual(compared["images"], 200)
        self.assertGreater(compared["hosts"], 250)
        self.assertGreater(compared["urls"], 350)
        self.assertGreater(compared["messages"], 290)
        self.assertEqual(compared["pdfs"], len(data["pdfs"]))

    def test_image_features_and_scores_match_from_raw_pixels(self):
        """Same pixels in, identical features and scores out: covers preprocessing, not just the scorer."""
        import io

        import numpy as np
        from PIL import Image

        from ml.image_features import crop_box, extract_features
        from ml.inference import score_image

        rng = np.random.default_rng(7)
        cases, expected = [], []
        for w, h, quality in [(64, 64, None), (700, 300, None), (530, 777, 85), (1024, 600, 55), (90, 500, 95), (63, 400, None)]:
            img = rng.integers(0, 256, (h, w, 3), dtype=np.uint8)
            img = (img // 32 * 32 + np.arange(w)[None, :, None] % 32).astype(np.uint8)  # structure plus noise
            if quality:
                buf = io.BytesIO()
                Image.fromarray(img).save(buf, format="JPEG", quality=quality)
                img = np.asarray(Image.open(io.BytesIO(buf.getvalue())).convert("RGB"), dtype=np.uint8)
            box = crop_box(w, h)
            if box is None:
                cases.append({"w": w, "h": h, "box": None})
                expected.append(None)
                continue
            x0, y0, cw, ch = box
            rgba = np.concatenate([img[y0:y0 + ch, x0:x0 + cw], np.full((ch, cw, 1), 255, np.uint8)], axis=2)
            cases.append({"w": w, "h": h, "box": [x0, y0, cw, ch], "rgba": rgba.ravel().tolist()})
            feats = extract_features(img)
            expected.append({"features": feats, "score": score_image(feats)["score"]})
        js = """
import { extractProvenanceFeatures, provenanceCropBox } from %r;
import { scoreImage } from %r;
import { readFileSync } from 'node:fs';
const c = JSON.parse(readFileSync(0, 'utf8'));
console.log(JSON.stringify(c.map((k) => {
  const b = provenanceCropBox(k.w, k.h);
  if (!b) return { box: null };
  const f = extractProvenanceFeatures(Uint8ClampedArray.from(k.rgba), b.width, b.height);
  return { box: [b.x, b.y, b.width, b.height], features: f, score: scoreImage(f).score };
})));
""" % ((ROOT / "web/src/lib/image-provenance.mjs").as_uri(), (ROOT / "web/src/lib/learned-models.mjs").as_uri())
        out = subprocess.run([NODE, "--input-type=module", "-e", js], input=json.dumps(cases), capture_output=True,
                             text=True, check=True, timeout=300)
        for case, want, got in zip(cases, expected, json.loads(out.stdout), strict=True):
            self.assertEqual(case["box"], got["box"])
            if want is None:
                continue
            self.assertEqual(want["features"], got["features"], f"{case['w']}x{case['h']}")
            self.assertEqual(want["score"], got["score"])

    def test_inference_abstains_on_invalid_input_while_models_are_active(self):
        from ml.image_features import FEATURE_NAMES
        from ml.inference import score_host, score_image, score_message
        valid = [0.1] * len(FEATURE_NAMES)
        self.assertIsNotNone(score_image(valid))
        self.assertIsNotNone(score_image(dict(zip(FEATURE_NAMES, valid))))
        self.assertIsNone(score_image(valid[:-1]))
        self.assertIsNone(score_image([*valid[:-1], True]))
        self.assertIsNone(score_image([*valid[:-1], float("nan")]))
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
