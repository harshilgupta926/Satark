import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeLocally } from '../src/lib/local-analysis.mjs';
import { scoreMessage } from '../src/lib/learned-models.mjs';

const severityOf = (result, label) => result.evidence.find(e => e.label === label)?.severity;

test('the validated email model (v3) high band counts as a serious sign', () => {
  const email = 'Dear valued customer, we have detected unusual sign-in activity on your mailbox account. Kindly verify '
    + 'your account details within 24 hours to avoid suspension of your email services. Follow the instructions below '
    + 'to validate your mailbox and restore full access. Failure to comply will result in permanent deactivation of your '
    + 'account. Regards, Mail Administrator Help Desk Team';
  const model = scoreMessage(email);
  assert.equal(model.version, 'satark-email-v3');
  assert.equal(model.band, 'high');
  assert.equal(severityOf(analyzeLocally(email), 'Email wording resembles scam messages'), 'high');
});

test('the validated SMS model (v3) high band is medium alone and serious with a rule', () => {
  const alone = 'URGENT! You have won a 1 week FREE membership in our 100,000 Prize Jackpot! Txt the word CLAIM to 81010';
  const model = scoreMessage(alone);
  assert.equal(model.version, 'satark-message-v3');
  assert.equal(model.band, 'high');
  const withRule = 'Congratulations! You won Rs 25,00,000 in KBC lucky draw. Call now to claim your prize money, pay processing fee first';
  assert.equal(scoreMessage(withRule).band, 'high');
  const severities = [alone, withRule].map(text => {
    const result = analyzeLocally(text);
    const others = result.evidence.filter(e => e.category !== 'learned-model').length;
    return { others, severity: severityOf(result, 'Wording resembles scam messages') };
  });
  for (const { others, severity } of severities) assert.equal(severity, others ? 'high' : 'medium');
  assert.ok(severities.some(s => s.others > 0), 'the second example must trigger a rule');
});
