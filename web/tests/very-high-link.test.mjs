import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeLocally } from '../src/lib/local-analysis.mjs';
import { scoreUrl, scoreHost } from '../src/lib/learned-models.mjs';

// Made-up address shaped like free-hosting phishing pages; not a real site.
const VERY_HIGH = 'https://myprojectfiles12345678.firebaseapp.com';

test('a whole-link score far above the high band is a clear alarm on its own', () => {
  assert.ok(scoreUrl(VERY_HIGH).score >= 7, 'fixture must stay above the very-high cut-off');
  assert.notEqual(scoreHost(new URL(VERY_HIGH).hostname).band, 'high', 'fixture must not rely on the hostname model');
  const result = analyzeLocally(VERY_HIGH);
  assert.ok(result.deterministic_signals.includes('Link is very close to known phishing links'));
  assert.ok(result.risk_score >= 40);
});

test('an ordinary link gets no very-high sign', () => {
  const result = analyzeLocally('https://example.com/about/team');
  assert.ok(!result.deterministic_signals.includes('Link is very close to known phishing links'));
});
