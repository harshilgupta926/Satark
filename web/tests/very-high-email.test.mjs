import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeLocally } from '../src/lib/local-analysis.mjs';
import { scoreMessage, VERY_HIGH_EMAIL } from '../src/lib/learned-models.mjs';

test('the very-high email cut-off applies only to the validated email model version', () => {
  assert.deepEqual(Object.keys(VERY_HIGH_EMAIL), ['satark-email-v3']);
});

test('an ordinary work email gets no very-high email sign', () => {
  const text = 'Hi team, attaching the minutes from Tuesday. We agreed to move the quarterly review to the 14th and ' +
    'Priya will circulate the budget spreadsheet by Friday. Please add comments in the shared document before then. ' +
    'Lunch will be provided at the meeting. Let me know if the new time does not work for you. Thanks, Arun';
  const score = scoreMessage(text);
  assert.equal(score.model, 'email');
  assert.ok(score.score < VERY_HIGH_EMAIL['satark-email-v3']);
  assert.ok(!analyzeLocally(text).deterministic_signals.includes('Email wording is very close to known phishing and fraud emails'));
});
