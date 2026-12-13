import test from 'node:test';
import assert from 'node:assert/strict';
import { borrowedBrand, embeddedAddressParams, hasAbusedTld, registrableDomain } from '../src/lib/link-identity.mjs';
import { analyzeLocally } from '../src/lib/local-analysis.mjs';
import { inspectUrl } from '../src/lib/url-inspection.mjs';

const labels = text => analyzeLocally(text, { includeLearnedModels: false }).evidence.map(item => item.label);

test('registrable domain handles two-part country suffixes', () => {
  assert.equal(registrableDomain('retail.onlinesbi.sbi'), 'onlinesbi.sbi');
  assert.equal(registrableDomain('www.sbi.co.in'), 'sbi.co.in');
  assert.equal(registrableDomain('login.evil.co.uk'), 'evil.co.uk');
  assert.equal(registrableDomain('a.b.c.xyz'), 'c.xyz');
});

test('a brand name or brand domain on someone else\'s domain is flagged', () => {
  for (const [host, brand] of [
    ['sbi-kyc-update.xyz', 'sbi'],
    ['paypal.com.secure-login.verify-account.xyz', 'paypal'],
    ['hdfc-netbanking.help', 'hdfc'],
    ['login.amazon.in.order-refund.top', 'amazon'],
    ['www.irctc-refund.in', 'irctc'],
    ['aadhaar-update.online', 'aadhaar'],
  ]) {
    assert.equal(borrowedBrand(host)?.brand, brand, host);
  }
});

test('brands on their own domains and lookalike words are not flagged', () => {
  for (const host of [
    'www.onlinesbi.sbi', 'sbi.co.in', 'netbanking.hdfcbank.com', 'www.paypal.com', 'www.amazon.in', 'amazon.fr',
    'google.com.au', 'accounts.google.com', 'www.google-analytics.com', 's3.amazonaws.com', 'applebees.com',
    'outlook.office365.com', 'www.irctc.co.in', 'myaadhaar.uidai.gov.in', 'paytmmall.com', 'sbilife.co.in',
  ]) {
    assert.equal(borrowedBrand(host), null, host);
  }
});

test('Indian brands do not get the country-site allowance', () => {
  assert.equal(borrowedBrand('sbi.co')?.brand, 'sbi');
  assert.equal(borrowedBrand('hdfc.in')?.brand, 'hdfc');
});

test('redirect parameters that carry another address are found', () => {
  assert.deepEqual(embeddedAddressParams(new URL('https://example.com/login?redirect=https://evil.xyz/a&x=1')), ['redirect']);
  assert.deepEqual(embeddedAddressParams(new URL('https://example.com/?q=https://example.org')), ['q']);
  assert.deepEqual(embeddedAddressParams(new URL('https://example.com/?next=/dashboard&page=2')), []);
});

test('abused domain endings are a weak signal only', () => {
  assert.equal(hasAbusedTld('cheap-deals.xyz'), true);
  assert.equal(hasAbusedTld('example.com'), false);
  assert.equal(hasAbusedTld('xyz'), false);
});

test('the SBI KYC scam is named as impersonation and categorised as phishing', () => {
  const result = analyzeLocally('URGENT: Your SBI account will be blocked today. Verify your KYC now at http://sbi-kyc-update.xyz/login and share the OTP to avoid suspension.',
    { includeLearnedModels: false });
  const found = result.evidence.map(item => item.label);
  assert.ok(found.includes('Link pretends to belong to SBI'), found.join(' | '));
  assert.ok(found.includes('Threat to block an account, card or service'), found.join(' | '));
  assert.equal(result.threat_category, 'Phishing');
  assert.ok(result.risk_score >= 70, 'score ' + result.risk_score);
});

test('UPI payment demands, legal threats and remote-access requests are flagged', () => {
  assert.ok(labels('Invoice overdue. Pay Rs 48,000 today via UPI to avoid legal action.').includes('Police, court or legal threat'));
  assert.ok(labels('Pay ₹4,999 now to release your parcel.').includes('Payment, prize, or transfer language'));
  assert.ok(labels('This is CBI. You are under digital arrest. Stay on the video call.').includes('Police, court or legal threat'));
  assert.ok(labels('Install AnyDesk so our executive can process your refund.').includes('Asks you to install a remote-access app'));
  assert.ok(labels('Share your UPI PIN to receive the cashback.').includes('Credential or secret-related language'));
});

test('ordinary messages about the same topics are not flagged as threats', () => {
  for (const text of [
    'Your KYC is complete. No action is needed.',
    'Reminder: the electricity bill is due on Friday.',
    'The meeting about legal compliance is moved to 3 pm.',
    'Our support team never asks you to install AnyDesk.',
  ]) {
    const found = labels(text);
    assert.ok(!found.includes('Threat to block an account, card or service'), text);
    assert.ok(!found.includes('Police, court or legal threat'), text);
  }
});

test('the link inspector reports impersonation and redirect parameters', () => {
  const result = inspectUrl('http://paypal.com.secure-login.verify-account.xyz/signin?redirect=https://paypal.com&token=abc');
  const titles = result.findings.map(item => item.title);
  assert.ok(titles.includes('Pretends to belong to PAYPAL'), titles.join(' | '));
  assert.ok(titles.includes('Carries another web address'), titles.join(' | '));
  assert.equal(inspectUrl('https://www.paypal.com/signin').findings.some(item => /Pretends/.test(item.title)), false);
});

test('Indian scam scripts are recognised in English, Hinglish and Hindi', () => {
  const cases = [
    ['Part time job: like YouTube videos and earn Rs 3000 daily. Join our Telegram task group.', 'Easy-money job or task offer'],
    ['Ghar baithe kamaye 5000 rupaye roz, abhi join karein', 'Easy-money job or task offer'],
    ['Dear consumer your electricity connection will be disconnected tonight at 9.30 pm. Contact electricity officer 9876543210', 'Threat to cut electricity or gas'],
    ['प्रिय ग्राहक, आज रात आपकी बिजली काट दी जाएगी', 'Threat to cut electricity or gas'],
    ['Your parcel is on hold due to incomplete address. Update within 24 hours.', 'Parcel held or address problem'],
    ['Aapka SBI account aaj block ho jayega, KYC update karein', 'Threat to block an account, card or service'],
    ['आपका खाता बंद कर दिया जाएगा', 'Threat to block an account, card or service'],
    ['Sir please share the OTP you received to complete the refund', 'Asks you to share an OTP or PIN'],
    ['Apna OTP bata dijiye, verification ke liye', 'Asks you to share an OTP or PIN'],
    ['Badhai ho! Aapne KBC lucky draw mein 25 lakh jeete hain', 'Payment, prize, or transfer language'],
  ];
  for (const [text, label] of cases) assert.ok(labels(text).includes(label), `${label}: ${text}`);
});

test('genuine bank advice about OTPs is not treated as a request', () => {
  for (const text of [
    'OTP for your transaction is 482913. Never share your OTP with anyone. -SBI',
    'Do not share this code with anyone, including bank staff.',
    'Yeh OTP kisi ke saath share na karein - HDFC Bank',
    'कृपया अपना ओटीपी किसी को न बताएं, बैंक कभी ओटीपी नहीं मांगता',
  ]) {
    const found = labels(text);
    assert.ok(!found.includes('Asks you to share an OTP or PIN'), text);
    assert.ok(!found.includes('Credential or secret-related language'), text);
  }
});

test('the wording model alone is a weak sign', () => {
  const result = analyzeLocally('Your monthly statement for card ending 1234 is ready. Total due Rs 4,520 by 15 Jan.');
  for (const item of result.evidence.filter(e => e.category === 'learned-model')) {
    assert.equal(item.severity, 'low', 'without a rule the model is shown as a low sign');
    assert.doesNotMatch(item.label, /partly/, 'the partial band is hidden unless a rule fired');
  }
});
