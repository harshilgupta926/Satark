import test from 'node:test';
import assert from 'node:assert/strict';
import { buildFeedback, saveFeedback, readFeedback, clearFeedback, exportFeedback, FEEDBACK_LIMIT } from '../src/lib/result-feedback.mjs';

function memoryStorage() {
  const map = new Map();
  return { getItem: k => (map.has(k) ? map.get(k) : null), setItem: (k, v) => map.set(k, String(v)), removeItem: k => map.delete(k) };
}
const base = { verdict: 'Phishing', score: 72, signs: ['Urgency or pressure language', 'Urgency or pressure language'], text: 'Pay now at http://x.example', sender: 'AD-HDFCBK-S' };

test('message text is stored only when the person opts in', () => {
  const without = buildFeedback({ ...base, correctLabel: 'genuine', includeText: false });
  assert.equal('text' in without, false);
  assert.equal('sender' in without, false);
  assert.equal(without.text_included, false);
  assert.deepEqual(without.satark_signs, ['Urgency or pressure language']);
  const withText = buildFeedback({ ...base, correctLabel: 'genuine', includeText: true });
  assert.equal(withText.text, base.text);
  assert.equal(withText.sender, base.sender);
});

test('only scam or genuine are accepted as the correct label', () => {
  assert.throws(() => buildFeedback({ ...base, correctLabel: 'maybe', includeText: false }));
});

test('reports are kept on the device, capped, exported and deletable', () => {
  const storage = memoryStorage();
  for (let i = 0; i < FEEDBACK_LIMIT + 5; i += 1) saveFeedback(storage, buildFeedback({ ...base, score: i, correctLabel: 'scam', includeText: false }));
  const list = readFeedback(storage);
  assert.equal(list.length, FEEDBACK_LIMIT);
  assert.equal(list[0].satark_score, 5, 'oldest reports are dropped first');
  const exported = JSON.parse(exportFeedback(list));
  assert.equal(exported.format, 'satark-result-feedback');
  assert.equal(exported.reports.length, FEEDBACK_LIMIT);
  clearFeedback(storage);
  assert.deepEqual(readFeedback(storage), []);
});

test('corrupt storage reads as empty instead of failing', () => {
  const storage = memoryStorage();
  storage.setItem('satark-result-feedback-v1', '{not json');
  assert.deepEqual(readFeedback(storage), []);
});
