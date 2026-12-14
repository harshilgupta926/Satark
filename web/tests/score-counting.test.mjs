import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeLocally } from '../src/lib/local-analysis.mjs';

test('the same warning on several links counts once', () => {
  const newsletter = [
    'Hi all, this week on the project list:',
    'Release notes: http://lists.example.org/archive/2026/notes.html',
    'Meeting minutes: http://lists.example.org/archive/2026/minutes.html',
    'Bug tracker: http://bugs.example.org/show_bug.cgi?id=4521',
    'Thanks to everyone who helped with testing.',
  ].join('\n');
  const result = analyzeLocally(newsletter, { includeLearnedModels: false });
  assert.ok(result.deterministic_signals.includes('Link is not encrypted (no HTTPS)'));
  assert.equal(result.risk_score, 14, 'three plain http links add one medium warning, not three');
});

test('different warnings still add up', () => {
  const result = analyzeLocally('Your account will be blocked today. Verify at http://bit.ly/verify-now',
    { includeLearnedModels: false });
  // no HTTPS (medium 14) + URL shortener (low 7) + account-block threat (medium 14)
  assert.equal(result.risk_score, 35);
});
