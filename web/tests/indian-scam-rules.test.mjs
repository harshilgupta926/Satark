import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeLocally } from '../src/lib/local-analysis.mjs';

const labels = text => new Set(analyzeLocally(text).evidence.map(e => e.label));

// Written for these tests from public advisory examples, not taken from the evaluation set.
test('advance-fee demands for loans, prizes and parcels are flagged', () => {
  for (const text of [
    'Congratulations! Your loan of Rs 2,00,000 is approved. Pay processing fee Rs 999 to receive the amount today.',
    'Aapne lucky draw me 5 lakh jeete hain. Claim karne ke liye verification fee Rs 1,500 transfer karein.',
    'Your parcel is held at customs. Pay clearance charges INR 85 to release it.',
  ]) assert.ok(labels(text).has('Asks for a fee before you receive money or a parcel'), text);
});

test('genuine offers that waive fees, and EMI reminders, are not advance-fee fraud', () => {
  for (const text of [
    'HDFC Bank: You are eligible for a pre-approved personal loan with zero processing fee. Apply in the HDFC app.',
    'Aapka home loan EMI Rs 24,500 due hai. Late fee se bachne ke liye time par pay karein.',
    'Your Amazon Pay later EMI of ₹3,250 was debited today.',
  ]) assert.ok(!labels(text).has('Asks for a fee before you receive money or a parcel'), text);
});

test('a personal mobile number offered to fix a bank or power problem is flagged; toll-free and delivery agents are not', () => {
  assert.ok(labels('Your electricity connection will be cut tonight. Call officer 9142836502 immediately.').has('Asks you to contact a personal mobile number'));
  assert.ok(labels('Rs 38,450 debited from your A/C. If not done by you, call 8740291583 to cancel.').has('Asks you to contact a personal mobile number'));
  assert.ok(!labels('SBI: Your card is blocked as requested. For help call 1800 1234 or our customer care.').has('Asks you to contact a personal mobile number'));
  assert.ok(!labels('Your Amazon parcel is out for delivery. Delivery agent 8492015839 will call you.').has('Asks you to contact a personal mobile number'));
});

test('task-scam offers on Telegram with daily earnings are flagged', () => {
  const found = labels('Ghar baithe YouTube videos like karke daily 3000 kamao. Contact on Telegram @hr_job_desk.');
  assert.ok(found.has('Moves you to Telegram or WhatsApp to earn money'));
  assert.ok(found.has('Promises a fixed daily income'));
});

test('no-document instant loans and casual requests for a code are flagged', () => {
  assert.ok(labels('Instant loan up to 50,000 with no documents and no CIBIL check. Download our app.').has('Instant loan with no documents or checks'));
  assert.ok(labels('bhai ek code gaya hoga tere number pe 6 digit ka, jaldi bhej de').has('Asks you to share an OTP or PIN'));
  assert.ok(labels('To claim your bonus, kindly provide the OTP received on your mobile.').has('Asks you to share an OTP or PIN'));
});

test('OTP and KYC confirmations are not treated as requests or threats', () => {
  const delivery = labels('Your Flipkart order is out for delivery today. Delivery OTP: 849302.');
  assert.ok(!delivery.has('Credential or secret-related language'));
  const kyc = labels('Your Kotak KYC has been successfully updated. Thank you.');
  assert.ok(!kyc.has('Threat to block an account, card or service'));
});
