// Browser check: a generated UPI QR shows "you pay" and brand-mismatch warnings on the QR page,
// and a scam message on Investigate offers "Report it" with a summary that can be copied.
// Usage: SATARK_WEB_URL=http://127.0.0.1:3000 node tests/upi-report-browser.mjs
import assert from 'node:assert/strict';
import { chromium } from 'playwright';
import qrcode from 'qrcode-generator';

const base = process.env.SATARK_WEB_URL || 'http://127.0.0.1:3000';

function qrPngDataUrl(text) {
  const qr = qrcode(0, 'M');
  qr.addData(text);
  qr.make();
  return qr.createDataURL(8, 4); // GIF data URL
}

const browser = await chromium.launch();
const context = await browser.newContext({ permissions: ['clipboard-read', 'clipboard-write'] });
const page = await context.newPage();
const errors = [];
page.on('pageerror', error => errors.push(error.message));

// QR page: decode a UPI QR claiming to be SBI with a preset amount.
await page.goto(base + '/qr', { waitUntil: 'networkidle' });
const dataUrl = qrPngDataUrl('upi://pay?pa=kyc.update123@ybl&pn=SBI%20KYC%20Refund&am=4999&tn=Refund%20to%20receive');
const gif = Buffer.from(dataUrl.split(',')[1], 'base64');
// The page accepts PNG/JPEG/WebP; convert the GIF to PNG in the browser.
const pngBase64 = await page.evaluate(async source => {
  const image = new Image();
  image.src = source;
  await image.decode();
  const canvas = document.createElement('canvas');
  canvas.width = image.width; canvas.height = image.height;
  canvas.getContext('2d').drawImage(image, 0, 0);
  return canvas.toDataURL('image/png').split(',')[1];
}, dataUrl);
assert.ok(gif.length > 0);
await page.locator('input[type=file]').first().setInputFiles({ name: 'upi.png', mimeType: 'image/png', buffer: Buffer.from(pngBase64, 'base64') });
await page.getByRole('button', { name: /decode qr locally/i }).click();
await page.getByText(/sends money from you/i).first().waitFor({ timeout: 20000 });
await page.getByText(/claims to be SBI/i).first().waitFor();
await page.getByText(/4,999/).first().waitFor();
console.log('QR page: UPI warnings shown');

// Investigate: a scam message offers Report it and copies the summary.
await page.goto(base + '/investigate', { waitUntil: 'networkidle' });
await page.getByLabel('Suspicious URL or message').fill('Dear customer your SBI account will be blocked today. Update KYC at http://sbi-kyc-update.top/verify and share the OTP.');
await page.getByRole('button', { name: /analyze content/i }).click();
await page.getByRole('heading', { name: 'Report it' }).waitFor({ timeout: 20000 });
await page.getByRole('button', { name: /copy report summary/i }).click();
await page.getByText(/Copied\. Paste it/).waitFor();
const copied = await page.evaluate(() => navigator.clipboard.readText());
assert.match(copied, /sbi-kyc-update\.top/);
assert.match(copied, /1930/);
assert.equal(await page.locator('a[href="https://cybercrime.gov.in/"]').count(), 1);
console.log('Investigate: Report it copies a summary');

assert.deepEqual(errors, [], 'no page errors');
await browser.close();
console.log('UPI and Report it browser check passed.');
