import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { FEATURE_DIM, MAX_PE_BYTES, byteEntropyHistogram, parseHeaders, peFeatureVector, stringFeatures } from '../src/lib/pe-features.mjs';
import { PE_MODEL, scorePe, scorePeVector } from '../src/lib/pe-model.mjs';

// Expected vectors come from the vendored EMBER2024 reference extractor (scripts/generate_pe_parity_fixture.py).
const fixture = JSON.parse(readFileSync(new URL('./fixtures/pe-parity.json', import.meta.url), 'utf8'));
const decode = (b64) => new Uint8Array(Buffer.from(b64, 'base64'));
const close = (a, b) => Math.abs(a - b) <= 1e-6 * Math.max(1, Math.abs(a), Math.abs(b));

test('browser PE features match the EMBER2024 reference on every fixture sample', () => {
  assert.equal(fixture.feature_dim, FEATURE_DIM);
  assert.equal(PE_MODEL.feature_names.length, FEATURE_DIM);
  for (const item of fixture.cases) {
    const vector = peFeatureVector(decode(item.base64));
    assert.equal(vector !== null, item.scoreable, item.name);
    if (!vector) continue;
    const bad = [];
    for (let i = 0; i < FEATURE_DIM; i++) if (!close(vector[i], item.features[i])) bad.push(PE_MODEL.feature_names[i]);
    assert.deepEqual(bad, [], item.name);
  }
});

test('browser PE model scores and bands match the Python reference', () => {
  assert.equal(fixture.model, PE_MODEL.name);
  for (const item of fixture.cases) {
    const got = scorePe(decode(item.base64));
    if (!item.scoreable) { assert.equal(got, null, item.name); continue; }
    assert.ok(Math.abs(got.score - item.score) < 1e-9, `${item.name}: ${got.score} vs ${item.score}`);
    assert.equal(got.band, item.band);
    assert.equal(got.model, 'pe');
  }
});

test('non-PE, truncated and oversized inputs give no signal', () => {
  assert.equal(scorePe(new Uint8Array(0)), null);
  assert.equal(scorePe(new TextEncoder().encode('MZ just text, not a program')), null);
  const good = decode(fixture.cases[0].base64);
  assert.ok(parseHeaders(good));
  assert.equal(parseHeaders(good.subarray(0, 0x80 + 24 + 50)), null);
  const badMagic = good.slice(); badMagic[0x80 + 24] = 0x07; badMagic[0x80 + 25] = 0x01;
  assert.equal(scorePe(badMagic), null);
  assert.equal(peFeatureVector(new Uint8Array(MAX_PE_BYTES + 1)), null);
});

test('byte-entropy windows and string statistics follow the EMBER definitions', () => {
  const zeros = byteEntropyHistogram(new Uint8Array(100));
  assert.equal(zeros[0], 100);
  const uniform = new Uint8Array(4096).map((_, i) => i % 256);
  const rows = byteEntropyHistogram(uniform);
  assert.equal(rows.slice(15 * 16).reduce((a, c) => a + c, 0), 3 * 2048);
  const s = stringFeatures(new TextEncoder().encode('\0abcd\0hello world\0https://x.test/\0'));
  assert.equal(s.numstrings, 2);
  assert.equal(s.matches.reduce((a, c) => a + c, 0), 2);
});

test('tree evaluation rejects malformed trees instead of looping', () => {
  const model = { init_logit: 0, trees: [[[0, 0.5, 0, 0, 0]]] };
  assert.throws(() => scorePeVector(model, [1]));
  assert.throws(() => scorePeVector({ init_logit: 0, trees: [[[0, 0.5, 5, 6, 0]]] }, [1]));
});
