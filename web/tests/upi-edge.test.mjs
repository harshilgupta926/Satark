import test from 'node:test';
import assert from 'node:assert/strict';
import { parseUpiUri, inspectUpi, presetAmount } from '../src/lib/upi.mjs';

const ids = (u) => inspectUpi(u).warnings.map((w) => w.id);

test('case-insensitive scheme, action and field names', () => {
  const r = inspectUpi('UPI://PAY?PA=A@OKAXIS&AM=100');
  assert.equal(r.parsed.ok, true);
  assert.equal(r.parsed.vpa.address, 'a@okaxis');
  assert.equal(presetAmount(r.parsed), 100);
});

test('percent-encoded payee and plus-as-space names decode', () => {
  assert.equal(parseUpiUri('upi://pay?pa=a%40okaxis&pn=Ram+Kumar').fields.pn, 'Ram Kumar');
});

test('duplicate payee with a different value is a high warning; same value is only a caution', () => {
  assert.ok(ids('upi://pay?pa=a@okaxis&pa=b@ybl').includes('conflicting-fields'));
  assert.ok(!ids('upi://pay?pa=a@okaxis&pa=a@okaxis').includes('conflicting-fields'));
  assert.equal(parseUpiUri('upi://pay?pa=a@okaxis&pa=b@ybl').vpa.address, 'a@okaxis');
});

test('payee name that carries a different UPI ID is flagged', () => {
  assert.ok(ids('upi://pay?pa=scam@ybl&pn=refunds@okaxis').includes('name-shows-other-id'));
  assert.ok(!ids('upi://pay?pa=ok@okaxis&pn=ok@okaxis').includes('name-shows-other-id'));
});

test('collect and mandate are high warnings; bank brand on wrong handle is a mismatch', () => {
  assert.equal(inspectUpi('upi://collect?pa=x@ybl&pn=Shop').warnings[0].severity, 'high');
  assert.equal(inspectUpi('upi://mandate?pa=x@ybl').warnings[0].id, 'you-pay');
  assert.ok(ids('upi://pay?pa=x@okaxis&pn=HDFC%20Bank').includes('identity-mismatch'));
  assert.ok(!ids('upi://pay?pa=x@hdfcbank&pn=HDFC%20Bank').includes('identity-mismatch'));
  assert.ok(!ids('upi://pay?pa=x@hdfcbank').includes('unknown-handle'), 'a bank own handle is not unknown');
  assert.ok(ids('upi://pay?pa=x@weirdhandle').includes('unknown-handle'));
});

test('receive-lure words, large amounts and invalid amounts', () => {
  assert.ok(ids('upi://pay?pa=x@ybl&tn=Refund%20cashback').includes('receive-lure'));
  assert.ok(ids('upi://pay?pa=x@ybl&am=50000').includes('large-amount'));
  assert.ok(ids('upi://pay?pa=x@ybl&am=1,000').includes('malformed'));
  assert.equal(presetAmount(parseUpiUri('upi://pay?pa=x@ybl&am=-5')), null);
});

test('malformed links are not ok and never throw', () => {
  for (const u of ['upi://', 'upi:pay?pa=x@ybl', 'upi://pay?pa=a b@ybl', 'upi://pay?pa=x@ybl&pn=%E0%A4%A', 'upi://refund?pa=x@ybl', '', null, undefined, 'https://x']) {
    assert.doesNotThrow(() => inspectUpi(u));
  }
  assert.equal(parseUpiUri('upi://pay?pa=a b@ybl').ok, false);
  assert.equal(parseUpiUri('upi://refund?pa=x@ybl').ok, false);
});

test('oversized input is rejected quickly', () => {
  const t = Date.now();
  const r = inspectUpi('upi://pay?pa=x@ybl&' + 'a=b&'.repeat(2_000_000));
  assert.equal(r.parsed.ok, false);
  assert.ok(Date.now() - t < 1000);
});
