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

test('app files, identity-detail requests and power-cut threats are flagged; maintenance notices are not', () => {
  assert.ok(labels('Your loan is ready. Install LoanNow.apk to receive ₹90,000 in 5 minutes.').has('Asks you to install an app file (.apk)'));
  assert.ok(labels('Prize of ₹1,23,456 is waiting. Kindly send your bank account number and PAN to claim.').has('Asks for bank or identity details'));
  assert.ok(!labels('Never share your bank account number or PAN with anyone who calls you.').has('Asks for bank or identity details'));
  assert.ok(labels('Mee current bill pending undi. Eeroju ratri power cut avtundi.').has('Threat to cut electricity or gas'));
  assert.ok(!labels('Scheduled maintenance: power cut in your area on Sunday 10am to 2pm.').has('Threat to cut electricity or gas'));
});

test('a pressure plus an unofficial way to act adds the combination sign once', () => {
  const result = analyzeLocally('Electricity Dept: your connection will be disconnected tonight. Call officer 6294718305 immediately.');
  assert.equal(result.evidence.filter(e => e.label === 'Pressure plus an unofficial way to act on it').length, 1);
  assert.ok(result.risk_score >= 40);
  assert.ok(!labels('URGENT: Your Airtel bill is due on 30 Sep. Pay in the Airtel app.').has('Pressure plus an unofficial way to act on it'));
});

test('fees written after the amount, and deposits to start a job, count as advance fees', () => {
  assert.ok(labels('₹48,300 ka loan mil raha hai, sirf Rs 1,650 fee. Call now.').has('Asks for a fee before you receive money or a parcel'));
  assert.ok(labels('Monthly salary 1 lakh. Sirf Rs 1,200 deposit karein aur job start karein.').has('Asks for a fee before you receive money or a parcel'));
});

test('round 4: an OTP to stop a payment, regional power-cut threats and prize claims on WhatsApp', () => {
  const labels = text => analyzeLocally(text, { includeLearnedModels: false }).deterministic_signals;
  assert.ok(labels('Quick! Your PhonePe payment of Rs 750 is pending. Use OTP 629174 to stop it now.').includes('Asks you to use an OTP to stop a payment'));
  assert.ok(labels('Aapka HDFC debit Rs. 4,560 pending hai. Abhi turant OTP 839274 enter karein varna account lock ho jayega.').includes('Asks you to use an OTP to stop a payment'));
  assert.ok(labels('Electricity Board: tumcha light bill pending aahe, aaj ratri power supply band keli jail.').includes('Threat to cut electricity or gas'));
  assert.ok(labels('KBC lucky draw e 25 lakh takar prize! Claim korar jonno WhatsApp e jogajog korun.').includes('Moves a prize claim to WhatsApp or Telegram'));
  // Genuine messages that must stay quiet.
  for (const text of [
    'Your OTP for the transaction of Rs 500 at Amazon is 482913. Do not share it with anyone. If not you, call 1800 1234 to block your card.',
    'OTP 591027 to verify your login. Valid for 10 minutes. Never share your OTP.',
    'Planned maintenance: power supply will be band on 25 June from 10am to 2pm in your area.',
    'Join our WhatsApp group for the office cricket match photos.',
  ]) {
    const found = labels(text);
    for (const label of ['Asks you to use an OTP to stop a payment', 'Threat to cut electricity or gas', 'Moves a prize claim to WhatsApp or Telegram']) {
      assert.ok(!found.includes(label), `${label} must not fire on: ${text}`);
    }
  }
});

test('an OTP or PIN request is labelled phishing and an advance fee a scam', () => {
  const otp = analyzeLocally('Rs 38,450 debit ho chuka hai. Turant OTP 714532 enter karke cancel karein, varna paisa wapas nahi aayega.', { includeLearnedModels: false });
  assert.equal(otp.threat_category, 'Phishing');
  const fee = analyzeLocally('Your loan of Rs 2,00,000 is approved. Pay Rs 1,499 processing fee today to release it.', { includeLearnedModels: false });
  assert.equal(fee.threat_category, 'Scam');
});

test('round 5: an OTP typed on a link, broader OTP wording, and model-plus-rule agreement', () => {
  const labels = (text, opts = { includeLearnedModels: false }) => analyzeLocally(text, opts).deterministic_signals;
  assert.ok(labels('Bank alert: suspicious login attempt. Verify your identity with OTP 745312 at https://auth.mybank.co/verify.')
    .includes('Asks you to type an OTP on a link'));
  assert.ok(labels('Namaste, aapka a/c me Rs.2,750 ka auto-debit hua hai. Cancel karne ke liye OTP 274819 type karein.')
    .includes('Asks you to use an OTP to stop a payment'));
  assert.ok(labels('Your SBI account will be locked unless you verify your OTP 824761 within 5 minutes.')
    .includes('Asks you to use an OTP to stop a payment'));
  assert.ok(!labels('Your OTP for login is 591027. Never share it. Download our app from https://www.hdfcbank.com/app')
    .includes('Asks you to type an OTP on a link'));
  // Agreement needs a rule other than generic urgency or "do not share" advice.
  const advice = analyzeLocally('ICICI Bank: Netbanking password reset request received. OTP holo 948210. Ei OTP karo sathe share korben na.');
  assert.ok(!advice.deterministic_signals.includes('Wording model and a warning sign agree'));
  const done = labels('Namaskar, ICICI Bank: Aapla PAN card ani Aadhaar link kelele KYC update safaltapoorvak poorn zale ahe. Dhanyawad.');
  assert.ok(!done.includes('Threat to block an account, card or service'));
});
