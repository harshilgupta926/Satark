import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeLocally } from '../src/lib/local-analysis.mjs';

const BLOCK_PAN = 'Threatens to block your account unless you update PAN or KYC';
const POWER_CALL = 'Threatens a power cut and sends you to a number to call';
const labels = (text) => analyzeLocally(text).deterministic_signals;

test('block threat plus a PAN or KYC update demand plus a link is a clear alarm (paraphrased public wording)', () => {
  for (const text of [
    'Dear customer your SBI YONO account will be blocked today. Please update your PAN card now, click here link',
    'DEAR HDFC USER your NetBanking will be suspended. Update PAN No. immediately, visit the link',
    'Dear user your A/C has been blocked, update your KYC immediately https://bit.ly/3xYzAbC',
    'Your bank account will be closed. Verify your Aadhaar and PAN details now: <URL>',
  ]) {
    const result = analyzeLocally(text);
    assert.ok(result.deterministic_signals.includes(BLOCK_PAN), text);
    assert.ok(result.risk_score >= 40, `${result.risk_score} ${text}`);
  }
});

test('genuine-looking bank wording stays quiet: branch advice, success notices, advice not to share, no threat', () => {
  for (const text of [
    'Your KYC has been updated successfully. Thank you for banking with us.',
    'Dear customer, to avoid account restrictions please visit your nearest branch with your PAN card to complete KYC.',
    'Never share your PAN or OTP with anyone. Your account will be blocked if you do not complete KYC at the branch.',
    'Reminder: your PAN is linked to your account. No action is needed.',
    'Your PAN update request is received. Reference 48392.',
  ]) {
    assert.ok(!labels(text).includes(BLOCK_PAN), text);
  }
});

test('a power cut tied to an unpaid bill and an officer to call is flagged, typos included', () => {
  for (const text of [
    'Dear consumer your electricity will be disconnected tonight because your previous bill was not updated. Contact electricity officer 9876543210',
    'Dear Consumer Your Elctricity power will be disconect today your bill was not update please contact elctricity office 9876543210 thanks.',
  ]) {
    assert.ok(analyzeLocally(text).deterministic_signals.includes(POWER_CALL), text);
  }
});

test('an ordinary electricity bill notice is not flagged', () => {
  for (const text of [
    'Your electricity bill of Rs 1,240 for November is generated. Pay by 20 Dec at the official app.',
    'Scheduled maintenance: power supply will be off in your area on Sunday 9 am to 1 pm.',
  ]) {
    assert.ok(!labels(text).includes(POWER_CALL), text);
  }
});
