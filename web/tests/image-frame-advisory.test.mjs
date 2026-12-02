import test from 'node:test';
import assert from 'node:assert/strict';
import { imageFrameAdvisory } from '../src/lib/image-frame-advisory.mjs';

test('frame advisory preserves model bands and reports null or failed scoring as unavailable', async () => {
  assert.equal(await imageFrameAdvisory({}, async () => ({ scoreImage: () => ({ band: 'high' }) })), 'high');
  assert.equal(await imageFrameAdvisory({}, async () => ({ scoreImage: () => null })), 'unavailable');
  assert.equal(await imageFrameAdvisory({}, async () => { throw new Error('synthetic scorer failure'); }), 'unavailable');
});
