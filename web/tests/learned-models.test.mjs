import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { MODELS, scoreHost, scoreImage, scoreMessage, scorePdf } from '../src/lib/learned-models.mjs';
import { FEATURE_NAMES, extractProvenanceFeatures, provenanceCropBox } from '../src/lib/image-provenance.mjs';
import { analyzeLocally } from '../src/lib/local-analysis.mjs';

const fixture = JSON.parse(readFileSync(new URL('./fixtures/model-parity.json', import.meta.url), 'utf8'));

test('JS URL-host scores match the UCI-only parity reference', () => {
  for (const item of fixture.hosts) {
    const got = scoreHost(item.host);
    assert.ok(got);
    assert.ok(Math.abs(got.score - item.score) < 1e-9, `${item.host}: ${got.score} vs ${item.score}`);
    assert.equal(got.band, item.band);
    assert.equal(got.model, 'url');
  }
});
test('JS message scores match the Python reference, including unicode and empty input', () => {
  for (const item of fixture.messages) {
    const got = scoreMessage(item.text);
    if (item.score === undefined) { assert.equal(got, null); continue; }
    assert.ok(got);
    assert.ok(Math.abs(got.score - item.score) < 1e-9, `${JSON.stringify(item.text.slice(0, 30))}: ${got.score} vs ${item.score}`);
    assert.equal(got.band, item.band);
    if (item.model) assert.equal(got.model, item.model);
  }
});

test('email model metadata records a held-out test disjoint from training', () => {
  assert.match(MODELS.email.training.split, /external held-out test, deduplicated against training/);
  assert.match(MODELS.email.training.split, /disjoint/);
});

test('JS PDF scores match the Python reference', () => {
  for (const item of fixture.pdfs) {
    const got = scorePdf(item.stats);
    assert.ok(got);
    assert.ok(Math.abs(got.score - item.score) < 1e-9, `pdf: ${got.score} vs ${item.score}`);
    assert.equal(got.band, item.band);
  }
});

test('image features and scores from raw pixels match the Python reference exactly', () => {
  assert.deepEqual(MODELS.image.feature_names, FEATURE_NAMES);
  assert.ok(fixture.images.length >= 4);
  for (const item of fixture.images) {
    const box = provenanceCropBox(item.width, item.height);
    assert.deepEqual([box.x, box.y, box.width, box.height], item.crop);
    const rgba = new Uint8ClampedArray(Buffer.from(item.rgba_base64, 'base64'));
    const features = extractProvenanceFeatures(rgba, box.width, box.height);
    assert.deepEqual(features, item.features);
    const got = scoreImage(features);
    assert.equal(got.score, item.score);
    assert.equal(got.band, item.band);
    assert.equal(got.version, MODELS.image.name);
  }
});

test('PDF v2 GBDT abstains on incomplete or non-finite structural features', () => {
  assert.equal(scorePdf({}), null);
  assert.equal(scorePdf({ pdfsizeKb: Number.NaN }), null);
  assert.equal(scorePdf({ pdfsizeKb: 12, pages: 1 }), null);
});

test('image scoring abstains on missing, short or non-finite features', () => {
  const valid = MODELS.image.feature_names.map(() => 0.2);
  assert.ok(scoreImage(valid));
  assert.equal(scoreImage(null), null);
  assert.equal(scoreImage(valid.slice(1)), null);
  assert.equal(scoreImage([...valid.slice(1), Number.NaN]), null);
  assert.equal(scoreImage([...valid.slice(1), '1']), null);
  assert.equal(provenanceCropBox(63, 500), null);
  assert.equal(extractProvenanceFeatures(new Uint8ClampedArray(10), 64, 64), null);
  assert.equal(extractProvenanceFeatures(new Uint8ClampedArray(600 * 600 * 4), 600, 600), null);
  assert.deepEqual(provenanceCropBox(4000, 3000), { x: 1744, y: 1240, width: 512, height: 512 });
});

test('shipped model files record their training data and held-out metrics', () => {
  assert.ok(MODELS.image.metrics.external_roc_auc > 0.75, 'image model external ROC-AUC');
  for (const m of Object.values(MODELS)) {
    assert.ok(m.metrics.test_roc_auc > 0.85, `${m.name} ROC-AUC ${m.metrics.test_roc_auc}`);
    assert.ok(m.metrics.at_high_threshold.false_positive_rate <= 0.06, `${m.name} FPR ${m.metrics.at_high_threshold.false_positive_rate}`);
    assert.match(JSON.stringify(m.training), /sha256/);
  }
});

test('analysis adds learned-model signals as advisory evidence and still works for benign text', () => {
  const bad = analyzeLocally(('WINNER! You have won a £1000 prize. Claim at http://secure-update-account.xyz/now. Verify your account immediately. ').repeat(5));
  assert.ok(bad.evidence.some((e) => e.category === 'learned-model'));
  assert.ok(bad.limitations.some((l) => /Built-in models .* not probabilities/i.test(l)));
  const good = analyzeLocally('Lunch at noon? Menu is at https://github.com/');
  assert.ok(!good.evidence.some((e) => e.category === 'learned-model'));
  assert.equal(good.learned_models.length, 5);
});
