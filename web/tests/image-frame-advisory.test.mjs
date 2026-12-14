import test from 'node:test';
import assert from 'node:assert/strict';
import { combineFrameScores, imageFrameAdvisory } from '../src/lib/image-frame-advisory.mjs';

test('frame advisory keeps model bands and scores and reports null or failed scoring as unavailable', async () => {
  assert.deepEqual(await imageFrameAdvisory([], async () => ({ scoreImage: () => ({ band: 'high', score: 5 }) })), { band: 'high', score: 5 });
  assert.deepEqual(await imageFrameAdvisory([], async () => ({ scoreImage: () => null })), { band: 'unavailable', score: null });
  assert.deepEqual(await imageFrameAdvisory([], async () => ({ scoreImage: () => ({ band: 'low', score: Number.NaN }) })), { band: 'unavailable', score: null });
  assert.deepEqual(await imageFrameAdvisory([], async () => { throw new Error('scorer failure'); }), { band: 'unavailable', score: null });
});

test('frame scores combine into highest and median frame, ignoring unscored frames', () => {
  const thresholds = { elevated: 1, high: 2 };
  const summary = combineFrameScores([{ score: 0.5 }, { score: 3 }, { score: null }, { score: 1.5 }, { score: 0 }], thresholds);
  assert.deepEqual(summary, { scored: 4, max: 3, median: 1, maxBand: 'high', medianBand: 'elevated' });
  assert.deepEqual(combineFrameScores([{ score: -1 }, { score: 0.2 }, { score: 0.4 }], thresholds),
    { scored: 3, max: 0.4, median: 0.2, maxBand: 'low', medianBand: 'low' });
  assert.equal(combineFrameScores([{ score: null }], thresholds).maxBand, 'unavailable');
  assert.equal(combineFrameScores(null, thresholds).scored, 0);
});
