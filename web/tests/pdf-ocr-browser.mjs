import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import { deflateSync } from 'node:zlib';
import sharp from 'sharp';
import { chromium } from 'playwright';

const baseURL = process.env.SATARK_WEB_URL || 'http://127.0.0.1:3000';
const browser = await chromium.launch({
  headless: true,
  ...(process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH ? { executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH } : {}),
});

function makeImageOnlyPdf(rgb, width, height) {
  const compressed = deflateSync(rgb);
  const pageContent = Buffer.from('q 600 0 0 400 0 0 cm /Im0 Do Q');
  const objects = [
    Buffer.from('<< /Type /Catalog /Pages 2 0 R >>'),
    Buffer.from('<< /Type /Pages /Kids [3 0 R] /Count 1 >>'),
    Buffer.from('<< /Type /Page /Parent 2 0 R /MediaBox [0 0 600 400] /Resources << /XObject << /Im0 4 0 R >> >> /Contents 5 0 R >>'),
    Buffer.concat([
      Buffer.from(`<< /Type /XObject /Subtype /Image /Width ${width} /Height ${height} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode /Length ${compressed.length} >>\nstream\n`),
      compressed,
      Buffer.from('\nendstream'),
    ]),
    Buffer.concat([
      Buffer.from(`<< /Length ${pageContent.length} >>\nstream\n`),
      pageContent,
      Buffer.from('\nendstream'),
    ]),
  ];
  const chunks = [Buffer.from('%PDF-1.4\n%\xE2\xE3\xCF\xD3\n', 'binary')];
  const offsets = [0];
  for (let index = 0; index < objects.length; index += 1) {
    offsets.push(Buffer.concat(chunks).length);
    chunks.push(Buffer.from(`${index + 1} 0 obj\n`));
    chunks.push(objects[index]);
    chunks.push(Buffer.from('\nendobj\n'));
  }
  const xrefOffset = Buffer.concat(chunks).length;
  chunks.push(Buffer.from(`xref\n0 ${objects.length + 1}\n0000000000 65535 f \n${offsets.slice(1).map(offset => `${String(offset).padStart(10, '0')} 00000 n \n`).join('')}trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`));
  return Buffer.concat(chunks);
}

try {
  const page = await browser.newPage({ acceptDownloads: true, viewport: { width: 390, height: 844 } });
  page.setDefaultTimeout(20_000);
  const errors = [];
  const offOrigin = [];
  const failedRequests = [];
  const consoleErrors = [];
  const ocrProgressLog = [];
  page.on('pageerror', error => errors.push(error.message));
  page.on('console', message => { if (message.type() === 'error') consoleErrors.push(message.text()); });
  page.on('requestfailed', request => failedRequests.push({ url: request.url(), error: request.failure()?.errorText || 'unknown' }));
  page.on('request', request => { if (new URL(request.url()).origin !== baseURL) offOrigin.push(request.url()); });
  const response = await page.goto(`${baseURL}/pdf-review`, { waitUntil: 'networkidle' });
  assert.equal(response?.status(), 200);
  const svg = Buffer.from(`<svg width="1200" height="800" xmlns="http://www.w3.org/2000/svg"><rect width="100%" height="100%" fill="white"/><text x="65" y="315" font-family="DejaVu Sans, Arial, sans-serif" font-size="78" font-weight="700" fill="black">URGENT PAYMENT</text><text x="65" y="430" font-family="DejaVu Sans, Arial, sans-serif" font-size="68" font-weight="700" fill="black">VERIFY ACCOUNT</text></svg>`);
  const { data: rgb, info } = await sharp(svg).removeAlpha().raw().toBuffer({ resolveWithObject: true });
  const pdfBytes = makeImageOnlyPdf(rgb, info.width, info.height);
  const expectedDigest = createHash('sha256').update(pdfBytes).digest('hex');

  await page.locator('#document-file').setInputFiles({ name: 'synthetic-scanned.pdf', mimeType: 'application/pdf', buffer: pdfBytes });
  await page.getByRole('button', { name: /extract and inspect locally/i }).click();
  await page.getByRole('status').filter({ hasText: /no selectable text was extracted/i }).waitFor();
  await page.getByRole('button', { name: /run local ocr \(english\)/i }).click();
  const ocrSuccess = page.getByRole('status').filter({ hasText: /local english ocr completed/i });
  const ocrFailure = page.getByRole('alert').filter({ hasText: /local ocr could not finish/i });
  const ocrOutcome = await Promise.race([
    ocrSuccess.waitFor({ state: 'visible', timeout: 60_000 }).then(() => 'success'),
    ocrFailure.waitFor({ state: 'visible', timeout: 60_000 }).then(() => 'failure'),
  ]).catch(async error => {
    const progress = await page.locator('body').innerText();
    throw new Error(`OCR did not reach a terminal state: ${error.message}. Visible progress: ${progress.slice(-1800)}. Failed requests: ${JSON.stringify(failedRequests)}. Console errors: ${JSON.stringify(consoleErrors)}. Page errors: ${JSON.stringify(errors)}`);
  });
  assert.equal(
    ocrOutcome,
    'success',
    `Local OCR must complete with bundled same-origin assets. Failure: ${await ocrFailure.innerText().catch(() => 'No OCR error was rendered.')}`,
  );

  const preview = page.locator('.extracted-text-preview');
  await page.getByRole('button', { name: /show extracted text/i }).click();
  const extracted = await preview.innerText();
  assert.match(extracted, /URGENT/i, 'OCR output should contain the synthetic scanned heading');
  assert.match(extracted, /PAYMENT/i, 'OCR output should contain the synthetic scanned payment text');
  assert.match(extracted, /VERIFY/i);
  assert.equal(await page.locator('.local-review-hash code').innerText(), expectedDigest, 'OCR must preserve the original-file SHA-256');
  const mobileWidth = await page.evaluate(() => ({ inner: window.innerWidth, scroll: document.documentElement.scrollWidth }));
  assert.ok(mobileWidth.scroll <= mobileWidth.inner + 1, `PDF OCR page overflows mobile viewport: ${JSON.stringify(mobileWidth)}`);

  const [download] = await Promise.all([
    page.waitForEvent('download'),
    page.getByRole('button', { name: /export summary \(txt\)/i }).click(),
  ]);
  const summary = await fs.readFile(await download.path(), 'utf8');
  assert.match(summary, /OCR used: English Tesseract OCR on 1 page/);
  assert.match(summary, new RegExp(expectedDigest));
  assert.match(summary, /recognition may be wrong/i);
  assert.deepEqual(errors, [], 'browser console must not contain page errors');
  assert.deepEqual(offOrigin, [], 'OCR must not contact a third-party runtime or language-data host');
  console.log('PDF OCR browser acceptance passed: generated scanned PDF, local recognition, bounded mobile review, source digest and inspected export.');
} finally {
  await browser.close();
}
