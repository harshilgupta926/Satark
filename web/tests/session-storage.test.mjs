import assert from 'node:assert/strict';
import test from 'node:test';
import { removeSessionValue } from '../src/lib/session-storage.mjs';

test('removeSessionValue returns true only after storage accepts removal', () => {
  const removed = [];
  assert.equal(removeSessionValue({ removeItem(key) { removed.push(key); } }, 'satark:last-analysis:v1'), true);
  assert.deepEqual(removed, ['satark:last-analysis:v1']);
  assert.equal(removeSessionValue({ removeItem() { throw new Error('storage blocked'); } }, 'satark:last-analysis:v1'), false);
});
