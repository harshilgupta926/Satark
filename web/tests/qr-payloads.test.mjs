import test from 'node:test';
import assert from 'node:assert/strict';
import jsQR from 'jsqr';
import qrcode from 'qrcode-generator';
import { scanAllQrCodes, analyzeQrPayload, parseEmvQr } from '../src/lib/qr-scanner.mjs';

/** Render payloads into an RGBA canvas (light background, dark modules), `cell` px per module. */
function render(payloads, { cell = 4, margin = 4, gap = 3, invert = false, cols = payloads.length } = {}) {
  const qrs = payloads.map((p) => { const q = qrcode(0, 'M'); q.addData(p, 'Byte'); q.make(); return q; });
  const size = Math.max(...qrs.map((q) => q.getModuleCount())) + margin * 2;
  const rows = Math.ceil(qrs.length / cols);
  const pitch = size + gap;
  const width = cols * pitch * cell;
  const height = rows * pitch * cell;
  const px = new Uint8ClampedArray(width * height * 4);
  const [bg, fg] = invert ? [0, 255] : [255, 0];
  for (let i = 0; i < width * height; i++) { px[i * 4] = px[i * 4 + 1] = px[i * 4 + 2] = bg; px[i * 4 + 3] = 255; }
  qrs.forEach((q, n) => {
    const ox = (n % cols) * pitch + margin, oy = Math.floor(n / cols) * pitch + margin;
    const m = q.getModuleCount();
    for (let r = 0; r < m; r++) for (let c = 0; c < m; c++) {
      if (!q.isDark(r, c)) continue;
      for (let y = 0; y < cell; y++) for (let x = 0; x < cell; x++) {
        const i = (((oy + r) * cell + y) * width + (ox + c) * cell + x) * 4;
        px[i] = px[i + 1] = px[i + 2] = fg;
      }
    }
  });
  return { px, width, height };
}

const ids = (a) => a.warnings.map((w) => w.id);

test('decodes a URL QR image and flags a shortener', () => {
  const { px, width, height } = render(['https://bit.ly/3abcXYZ']);
  const [hit] = scanAllQrCodes(px, width, height);
  assert.equal(hit.payload, 'https://bit.ly/3abcXYZ');
  assert.equal(hit.analysis.kind, 'url');
  assert.ok(ids(hit.analysis).includes('shortened-url'));
  assert.ok(hit.bounds && hit.bounds.width > 20);
});

test('decodes an inverted (light-on-dark) code', () => {
  const { px, width, height } = render(['https://example.com/a'], { invert: true });
  assert.equal(scanAllQrCodes(px, width, height)[0]?.payload, 'https://example.com/a');
});

test('decodes two codes in one image', () => {
  const { px, width, height } = render(['https://example.com/one', 'upi://pay?pa=a@okaxis&pn=A'], { gap: 6 });
  const got = scanAllQrCodes(px, width, height, 4).map((h) => h.payload).sort();
  assert.deepEqual(got, ['https://example.com/one', 'upi://pay?pa=a@okaxis&pn=A'].sort());
});

test('blank, tiny and truncated buffers return nothing and do not throw', () => {
  assert.deepEqual(scanAllQrCodes(new Uint8ClampedArray(16), 100, 100), []);
  assert.deepEqual(scanAllQrCodes(new Uint8ClampedArray(4), 1, 1), []);
  const noise = new Uint8ClampedArray(200 * 200 * 4).map((_, i) => (i * 2654435761) >>> 24);
  assert.ok(Array.isArray(scanAllQrCodes(noise, 200, 200, 4, { budgetMs: 1500 })));
});

test('scan budget: a tiny budget costs about one decoder call, not every pass and tile', () => {
  const w = 400, h = 400;
  const noise = new Uint8ClampedArray(w * h * 4);
  for (let i = 0; i < noise.length; i++) noise[i] = i % 4 === 3 ? 255 : ((i * 1103515245 + 12345) >>> 16) & 255;
  // jsQR itself cannot be interrupted, so measure one call and compare.
  let t = Date.now();
  jsQR(noise, w, h, { inversionAttempts: 'attemptBoth' });
  const single = Date.now() - t;
  t = Date.now();
  assert.ok(Array.isArray(scanAllQrCodes(noise, w, h, 4, { budgetMs: 1 })));
  const budgeted = Date.now() - t;
  assert.ok(budgeted < single * 3 + 300, `budgeted ${budgeted}ms vs single decoder call ${single}ms`);
});

test('UPI intent: amount, collect request and payee-name mismatch', () => {
  const a = analyzeQrPayload('upi://pay?pa=shop@okaxis&pn=SBI%20Customer%20Care&am=49999&cu=INR');
  assert.equal(a.kind, 'upi');
  assert.equal(a.details.payee, 'shop@okaxis');
  assert.ok(a.warnings.length > 0);
  const c = analyzeQrPayload('upi://collect?pa=x@ybl&pn=Refund&am=5000');
  assert.equal(c.kind, 'upi');
  assert.ok(c.warnings.some((w) => w.severity === 'high'), 'collect request is a pay-out trap');
  assert.equal(analyzeQrPayload('gpay://upi/pay?pa=x@okaxis&pn=X').kind, 'upi');
});

test('Wi-Fi payloads: open, WEP, escaping, brand-name SSID', () => {
  const open = analyzeQrPayload('WIFI:T:nopass;S:Cafe;;');
  assert.equal(open.kind, 'wifi');
  assert.ok(ids(open).includes('open-wifi'));
  assert.ok(ids(analyzeQrPayload('WIFI:T:WEP;S:x;P:abc;;')).includes('weak-wifi'));
  const esc = analyzeQrPayload('WIFI:T:WPA;S:a\\;b\\:c;P:pw;H:true;;');
  assert.equal(esc.details.ssid, 'a;b:c');
  assert.ok(ids(esc).includes('hidden-wifi'));
  assert.ok(ids(analyzeQrPayload('WIFI:T:WPA;S:SBI Free WiFi;P:pw;;')).includes('wifi-brand-name'));
});

test('vCard / MECARD: brand claims, forwarding codes and international numbers', () => {
  const v = analyzeQrPayload('BEGIN:VCARD\nVERSION:3.0\nFN:SBI Customer Care\nTEL;TYPE=CELL:+44 20 7946 0958\nURL:http://bit.ly/x\nEND:VCARD');
  assert.equal(v.kind, 'contact');
  assert.ok(ids(v).includes('contact-claims-brand'));
  assert.ok(ids(v).includes('international-number'));
  assert.ok(ids(v).includes('shortened-url'));
  const m = analyzeQrPayload('MECARD:N:Bob;TEL:**21*9999999999#;;');
  assert.equal(m.kind, 'contact');
  assert.ok(ids(m).includes('call-forwarding-code'));
});

test('tel: and sms: payloads', () => {
  assert.ok(ids(analyzeQrPayload('tel:*401*9876543210%23')).includes('call-forwarding-code'));
  assert.ok(ids(analyzeQrPayload('tel:*#06#')).includes('ussd-code'));
  assert.equal(analyzeQrPayload('tel:+919876543210').warnings.length, 0);
  const s = analyzeQrPayload('SMSTO:+919876543210:REGISTER 1234567890ABCDEF');
  assert.equal(s.kind, 'sms');
  assert.ok(ids(s).includes('sms-binding'));
  assert.ok(ids(analyzeQrPayload('sms:+14155550100?body=hello')).includes('international-number'));
});

test('lookalike / dangerous / app-install URLs', () => {
  assert.equal(analyzeQrPayload('javascript:alert(1)').kind, 'dangerous');
  assert.ok(ids(analyzeQrPayload('https://files.example.com/kyc-update.apk')).includes('app-download'));
  const look = analyzeQrPayload('https://sbi-secure-login.xyz/verify');
  assert.equal(look.kind, 'url');
  assert.ok(look.warnings.length > 0);
  assert.ok(ids(analyzeQrPayload('intent://x#Intent;package=com.anydesk.anydeskandroid;end')).includes('remote-access-app'));
  assert.ok(ids(analyzeQrPayload('bitcoin:bc1qxyz')).includes('crypto-payment'));
});

test('Bharat QR parsing and bad EMV input', () => {
  assert.equal(parseEmvQr('hello'), null);
  assert.equal(parseEmvQr('000201' + '99' + '99' + 'x'), null);
  assert.equal(analyzeQrPayload('000201garbage').kind, 'text');
});

test('huge payload text stays bounded', () => {
  const t = Date.now();
  const a = analyzeQrPayload('https://example.com/' + 'a'.repeat(5_000_000));
  assert.ok(Date.now() - t < 2000);
  assert.ok(a.kind);
  assert.equal(analyzeQrPayload(null).kind, 'empty');
});
