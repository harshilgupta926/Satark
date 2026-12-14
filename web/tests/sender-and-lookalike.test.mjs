import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { parseSender, senderSignals, senderBrand } from '../src/lib/sender-header.mjs';
import { lookalikeDomain, skeleton, unicodeHost } from '../src/lib/lookalike-domain.mjs';
import { knownBrands } from '../src/lib/link-identity.mjs';
import { analyzeLocally } from '../src/lib/local-analysis.mjs';
import { inspectUrl } from '../src/lib/url-inspection.mjs';

const KYC = 'Dear customer, your HDFC Bank KYC has expired. Update now or your account will be blocked.';
const labels = (text, sender) => analyzeLocally(text, { includeLearnedModels: false, sender }).evidence.map(item => item.label);

test('each TRAI header suffix is read with its meaning', () => {
  for (const [raw, suffix, meaning] of [
    ['AD-HDFCBK-P', 'P', 'promotional'],
    ['AD-HDFCBK-S', 'S', 'service'],
    ['VM-SBIINB-T', 'T', 'transactional'],
    ['JD-UIDAI-G', 'G', 'government'],
  ]) {
    const parsed = parseSender(raw);
    assert.equal(parsed.kind, 'header', raw);
    assert.equal(parsed.suffix, suffix, raw);
    assert.equal(parsed.suffixMeaning, meaning, raw);
  }
  const old = parseSender('vm-sbiinb');
  assert.equal(old.prefix, 'VM');
  assert.equal(old.id, 'SBIINB');
  assert.equal(old.suffix, null);
});

test('phone numbers are told apart from headers', () => {
  assert.equal(parseSender('+91 98765 43210').kind, 'mobile');
  assert.equal(parseSender('9876543210').kind, 'mobile');
  assert.equal(parseSender('+44 7700 900123').kind, 'international');
  assert.equal(parseSender(''), null);
  assert.equal(parseSender('   '), null);
});

test('no sender, no sender signal', () => {
  assert.deepEqual(senderSignals('', KYC), []);
  assert.deepEqual(senderSignals(undefined, KYC), []);
  assert.ok(!labels(KYC).some(label => /sender|mobile number|promotional/i.test(label)));
});

test('a bank message from a mobile or foreign number is a high warning', () => {
  const [mobile] = senderSignals('+91 98765 43210', KYC);
  assert.equal(mobile.severity, 'high');
  assert.match(mobile.label, /personal mobile number/);
  const [foreign] = senderSignals('+234 803 123 4567', 'Your UPI account is blocked, share OTP');
  assert.equal(foreign.severity, 'high');
  assert.ok(labels(KYC, '9876543210').includes('Bank or payment message from a personal mobile number'));
  // An everyday text from a friend is not flagged for being from a mobile number.
  assert.deepEqual(senderSignals('9876543210', 'Reached home, call you later'), []);
});

test('an account message from a promotional (-P) header is a medium warning', () => {
  const signals = senderSignals('AD-HDFCBK-P', KYC);
  assert.equal(signals.length, 1);
  assert.equal(signals[0].severity, 'medium');
  assert.match(signals[0].label, /promotional sender/);
  assert.deepEqual(senderSignals('AD-HDFCBK-S', KYC), []);
  assert.deepEqual(senderSignals('VM-HDFCBK-T', 'Rs 500 debited from HDFC Bank A/c XX1234. Not you? Call 18002586161'), []);
  // A brand offer from a promotional header is what -P is for.
  assert.deepEqual(senderSignals('AD-MYNTRA-P', 'Get 10% off with HDFC Bank credit cards this weekend'), []);
});

test('a sender ID that is not the named brand is a medium warning', () => {
  const [mismatch] = senderSignals('VM-ICICIB-S', 'SBI: your YONO account is blocked. Verify KYC at the link.');
  assert.equal(mismatch.severity, 'medium');
  assert.equal(mismatch.label, 'Sender ID does not match the brand in the message');
  assert.match(mismatch.explanation, /ICICI Bank/);
  const [unknown] = senderSignals('AX-KYCUPD-S', KYC);
  assert.equal(unknown.label, 'Sender ID does not match the brand in the message');
  // Known IDs and IDs carrying the brand's short name match.
  assert.deepEqual(senderSignals('JM-CBSSBI-S', 'SBI: Your A/c X1234 is debited by Rs 200'), []);
  assert.deepEqual(senderSignals('JK-HDFCBK-S', KYC), []);
  // A payment app alert that also names the bank is fine.
  assert.deepEqual(senderSignals('VM-PHONPE-S', 'Rs 200 debited from your HDFC Bank account via PhonePe UPI'), []);
  assert.equal(senderBrand('CBSSBI'), 'sbi');
});

test('lookalike domains are flagged', () => {
  for (const [host, brand] of [
    ['paytrn.com', 'paytm'],
    ['hdfcbank-kyc.in', 'hdfc'],
    ['аpple.com', 'apple'], // Cyrillic а
    ['rnicrosoft.com', 'microsoft'],
    ['icici-bank.co', 'icici'],
    ['paypa1.com', 'paypal'],
    ['flipkrat.com', 'flipkart'],
    ['paytm.co', 'paytm'],
  ]) {
    assert.equal(lookalikeDomain(host)?.brand, brand, host);
  }
  const fromUrl = new URL('https://аpple.com/').hostname;
  assert.match(fromUrl, /^xn--/);
  assert.equal(lookalikeDomain(fromUrl)?.kind, 'characters');
  assert.equal(unicodeHost(fromUrl), 'аpple.com');
  assert.equal(skeleton('rnicrosoft'), 'microsoft');
});

test('genuine brand domains are never flagged', () => {
  for (const host of ['hdfcbank.com', 'onlinesbi.sbi', 'apple.com', 'microsoft.com', 'www.amazon.in', 'amazon.fr', 'netbanking.hdfcbank.com']) {
    assert.equal(lookalikeDomain(host), null, host);
  }
  for (const { domains } of knownBrands()) {
    for (const domain of domains) assert.equal(lookalikeDomain(domain), null, domain);
  }
});

test('lookalike links reach the message check and the link inspector', () => {
  const found = labels('Your Paytm wallet is on hold. Re-verify at https://paytrn.com/kyc');
  assert.ok(found.includes('Link imitates PAYTM'), found.join(' | '));
  const inspected = inspectUrl('https://rnicrosoft.com/login');
  assert.ok(inspected.findings.some(item => item.title === 'Imitates MICROSOFT'));
  // The older brand check already names icici-bank.co; it is not reported twice.
  const icici = labels('Update KYC at https://icici-bank.co/kyc');
  assert.equal(icici.filter(label => /ICICI/.test(label)).length, 1, icici.join(' | '));
});

test('the analyze route passes an optional, bounded sender', () => {
  const route = readFileSync(new URL('../src/app/api/analyze/route.ts', import.meta.url), 'utf8');
  assert.match(route, /MAX_SENDER_CHARS = 40/);
  assert.match(route, /analyzeLocally\(input\.trim\(\), \{ sender: senderText \}\)/);
  const page = readFileSync(new URL('../src/app/investigate/page.tsx', import.meta.url), 'utf8');
  assert.match(page, /htmlFor="sender"/);
});
