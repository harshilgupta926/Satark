import test from 'node:test';
import assert from 'node:assert/strict';
import { inspectUpi, parseUpiUri, presetAmount, upiWarnings, claimedIdentity } from '../src/lib/upi.mjs';
import { buildReportSummary, extractIndicators, shouldOfferReport, REPORT_LINKS } from '../src/lib/report-summary.mjs';

const ids = uri => upiWarnings(parseUpiUri(uri)).map(w => w.id);

test('a normal merchant QR parses and still says that scanning sends money', () => {
  const parsed = parseUpiUri('upi://pay?pa=chaiwala.shop@okaxis&pn=Ramu%20Tea%20Stall&mc=5812&cu=INR');
  assert.equal(parsed.ok, true);
  assert.equal(parsed.vpa.handle, 'okaxis');
  assert.equal(parsed.fields.pn, 'Ramu Tea Stall');
  assert.deepEqual(ids(parsed.raw), ['you-pay']);
});

test('a "receive money" QR with a preset amount is flagged', () => {
  const found = ids('upi://pay?pa=refund.desk@ybl&pn=Refund&am=4999&tn=Cashback%20refund%20to%20receive');
  assert.ok(found.includes('you-pay'));
  assert.ok(found.includes('receive-lure'));
  assert.equal(presetAmount(parseUpiUri('upi://pay?pa=a@ybl&am=4999')), 4999);
});

test('a payee name claiming a bank on an unrelated UPI ID is flagged', () => {
  assert.equal(claimedIdentity('SBI KYC Desk')?.name, 'sbi');
  assert.ok(ids('upi://pay?pa=kyc.update123@ybl&pn=SBI%20KYC%20Desk').includes('identity-mismatch'));
});

test('collect requests and mandates are described as money leaving you', () => {
  assert.equal(upiWarnings(parseUpiUri('upi://collect?pa=x@ybl&am=10'))[0].title, 'This is a payment request');
  assert.match(upiWarnings(parseUpiUri('upi://mandate?pa=x@ybl'))[0].detail, /again and again/);
});

test('malformed links are reported, not trusted', () => {
  for (const uri of ['upi://pay?pn=NoPayee', 'upi://pay?pa=not-an-id', 'upi://pay?pa=a@ybl&am=12abc', 'upi://pay?pa=a@ybl&pn=%E0%A4', 'upi:pay']) {
    const parsed = parseUpiUri(uri);
    assert.ok(parsed.problems.length > 0, uri);
    assert.ok(ids(uri).includes('malformed'), uri);
  }
  assert.equal(parseUpiUri('upi://pay?pa=a@ybl&pa=b@ybl').fields.pa, 'a@ybl', 'first payee wins');
});

test('inspectUpi ignores text that is not a UPI link', () => {
  assert.equal(inspectUpi('https://example.com').parsed.ok, false);
});

test('the report summary carries only what the user gave, and the official links', () => {
  const content = 'Your SBI account is blocked. Update KYC at http://sbi-kyc.top/x or pay 9876543210@ybl. Call 98765 43210.';
  const summary = buildReportSummary({ kind: 'message', content, verdict: 'Phishing', signs: ['Link pretends to belong to SBI'], checkedAt: new Date(2026, 11, 14, 10, 5) });
  assert.match(summary, /sbi-kyc\.top/);
  assert.match(summary, /9876543210@ybl/);
  assert.match(summary, /9876543210/);
  assert.match(summary, /SATARK result: Phishing/);
  assert.match(summary, /1930/);
  assert.doesNotMatch(summary, /@gmail|user agent|ip address/i);
  assert.equal(REPORT_LINKS.cybercrime, 'https://cybercrime.gov.in/');
  assert.match(REPORT_LINKS.chakshu, /^https:\/\/sancharsaathi\.gov\.in\//);
  assert.deepEqual(extractIndicators('mail me at a@b.com').upiIds, [], 'an email address is not a UPI ID');
});

test('Report it is offered only for scam and phishing results', () => {
  assert.equal(shouldOfferReport('Phishing'), true);
  assert.equal(shouldOfferReport('Scam'), true);
  assert.equal(shouldOfferReport('Suspicious'), false);
  assert.equal(shouldOfferReport('Needs review'), false);
});
