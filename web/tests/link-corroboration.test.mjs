import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeLocally } from '../src/lib/local-analysis.mjs';

const CORROBORATED = 'Its web address also matches known phishing sites';

test('a link both models rate high gets two serious signs', () => {
  const result = analyzeLocally('http://secure-paypa1-login-verify.xyz/account/update.php');
  const signs = Object.fromEntries(result.evidence.map(e => [e.label, e.severity]));
  assert.equal(signs['Link looks like known phishing links'], 'high');
  assert.equal(signs[CORROBORATED], 'high');
  assert.ok(result.risk_score >= 40);
});

test('genuine help and documentation subdomains are not flagged', () => {
  for (const url of ['https://docs.github.com/en/get-started', 'https://help.barclays.co.uk/accounts']) {
    const result = analyzeLocally(url);
    assert.ok(!result.evidence.some(e => e.label === CORROBORATED), url);
    assert.ok(result.risk_score < 40, url);
  }
});
