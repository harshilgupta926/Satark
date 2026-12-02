import test from 'node:test';
import assert from 'node:assert/strict';
import { extractImageFeatureStats } from '../src/lib/image-forensics.mjs';

test('image features use measured JPEG residual pixels and bound flat/color inputs', () => {
  const original = new Uint8ClampedArray(3 * 3 * 4);
  const recompressed = new Uint8ClampedArray(3 * 3 * 4);
  for (let offset = 0; offset < original.length; offset += 4) {
    original.set([100, 100, 100, 255], offset);
    recompressed.set([80, 80, 80, 255], offset);
  }

  assert.deepEqual(extractImageFeatureStats(original, recompressed, 3), {
    elaMean: 20,
    elaStd: 0,
    elaHighRatio: 1,
    lapMean: 0,
    lapStd: 0,
    flatRatio: 1,
    satMean: 0,
  });
});

test('image feature extraction abstains on malformed or unbounded pixel arrays', () => {
  assert.equal(extractImageFeatureStats(new Uint8Array(1), new Uint8Array(1), 3), null);
  assert.equal(extractImageFeatureStats(new Uint8Array(4), new Uint8Array(4), 0), null);
  assert.equal(extractImageFeatureStats(new Uint8Array(4), new Uint8Array(4), 4096), null);
});
