import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import { chromium } from 'playwright';
import * as pdfjsLib from 'pdfjs-dist/legacy/build/pdf.mjs';

const baseURL = process.env.SATARK_WEB_URL || 'http://127.0.0.1:3000';
const browser = await chromium.launch({
  headless: true,
  ...(process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH
    ? { executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH }
    : {}),
});

try {
  const page = await browser.newPage({ acceptDownloads: true });
  page.setDefaultTimeout(15_000);
  page.on('pageerror', error => { throw error; });
  const response = await page.goto(`${baseURL}/reports`, { waitUntil: 'networkidle' });
  assert.ok(response && response.status() === 200, 'reports page should load successfully');
  assert.equal(await page.getByRole('button', { name: /download report \(\.pdf\)/i }).isDisabled(), true,
    'an empty report should not offer an enabled PDF download');

  const notes = [
    'Synthetic PDF acceptance fixture. Reports are local review artifacts, not proof of authenticity.',
    'Accented Latin: café, naïve, résumé.',
    'Mixed scripts: सुरक्षा परीक्षण · 安全確認 · 🔒',
    'Wrapped URL: https://example.invalid/' + 'segment-'.repeat(45) + 'end',
    'Long unbroken token: ' + 'A'.repeat(512),
    ...Array.from({ length: 220 }, (_, index) => `Observation ${index + 1}: synthetic content checks wrapping, pagination and footers.`),
  ].join('\n\n');
  await page.getByLabel('Review notes').fill(notes);

  const [download] = await Promise.all([
    page.waitForEvent('download'),
    page.getByRole('button', { name: /download report \(\.pdf\)/i }).click(),
  ]);
  assert.match(download.suggestedFilename(), /\.pdf$/i, 'export should have a PDF filename');
  const bytes = await fs.readFile(await download.path());
  assert.equal(bytes.subarray(0, 5).toString('ascii'), '%PDF-', 'download should have a PDF header');
  assert.ok(bytes.subarray(-2048).toString('latin1').includes('%%EOF'), 'download should have a PDF end marker');

  const document = await pdfjsLib.getDocument({ data: new Uint8Array(bytes), disableWorker: true }).promise;
  assert.ok(document.numPages >= 2, 'long reports should paginate');
  const pages = [];
  for (let number = 1; number <= document.numPages; number += 1) {
    const parsedPage = await document.getPage(number);
    const content = await parsedPage.getTextContent();
    pages.push(content.items.map(item => ('str' in item ? item.str : '')).join(' '));
  }
  const extracted = pages.join('\n');
  assert.match(extracted, /Synthetic PDF acceptance fixture/);
  assert.match(extracted, /Observation 220/);
  assert.match(extracted, /Page 1 of/);
  assert.match(await page.locator('.export-feedback').innerText(), /PDF was sent/i);

  const tenantId = '22222222-2222-4222-8222-222222222222';
  const caseId = '33333333-3333-4333-8333-333333333333';
  const reportRows = ['tampered', 'verified', 'oversized'].map(id => ({
    id: `report-${id}`,
    tenant_id: tenantId,
    case_id: caseId,
    title: `Synthetic ${id} report`,
    report_version: 1,
    snapshot_sha256: 'a'.repeat(64),
    created_at: new Date().toISOString(),
  }));
  await page.route('**/api/**', async route => {
    const url = new URL(route.request().url());
    let body;
    if (url.pathname === '/api/auth/session') body = { user: { id: '11111111-1111-4111-8111-111111111111' }, expires_in: 259200 };
    else if (url.pathname === '/api/workspaces') body = { workspaces: [{ id: tenantId, name: 'Synthetic workspace', role: 'owner' }] };
    else if (url.pathname === '/api/cases') body = { cases: [{ id: caseId, title: 'Synthetic case', status: 'open', severity: 'low' }] };
    else if (url.pathname === '/api/reports' && route.request().method() === 'GET') body = { reports: reportRows };
    else if (url.pathname === '/api/reports/report-tampered') body = {
      report: { snapshot: { marker: 'must-not-export-tampered-snapshot' } },
      integrity: { matched: false, expected_sha256: 'a'.repeat(64), actual_sha256: 'b'.repeat(64) },
    };
    else if (url.pathname === '/api/reports/report-verified') body = {
      report: { snapshot: { marker: 'verified-snapshot-acceptance' } },
      integrity: { matched: true, expected_sha256: 'c'.repeat(64), actual_sha256: 'c'.repeat(64) },
    };
    else if (url.pathname === '/api/reports/report-oversized') body = {
      report: { snapshot: { marker: 'oversized-snapshot-acceptance', content: 'x'.repeat(300_001) } },
      integrity: { matched: true, expected_sha256: 'd'.repeat(64), actual_sha256: 'd'.repeat(64) },
    };
    else return route.fulfill({ status: 404, contentType: 'application/json', body: JSON.stringify({ error: 'Unexpected mock API request.' }) });
    return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(body) });
  });
  await page.addInitScript(id => localStorage.setItem('satark:active-tenant:v1', id), tenantId);
  await page.reload({ waitUntil: 'networkidle' });

  const historyRows = page.locator('.report-history-row');
  await historyRows.nth(0).getByRole('button', { name: /verify & save pdf/i }).waitFor();
  const tamperedDownload = page.waitForEvent('download', { timeout: 1000 }).then(() => true, () => false);
  await historyRows.nth(0).getByRole('button', { name: /verify & save pdf/i }).click();
  await page.getByRole('alert').filter({ hasText: /integrity check did not pass/i }).waitFor();
  assert.equal(await tamperedDownload, false, 'a report whose stored digest does not match must not produce a PDF');

  const [verifiedDownload] = await Promise.all([
    page.waitForEvent('download'),
    historyRows.nth(1).getByRole('button', { name: /verify & save pdf/i }).click(),
  ]);
  const verifiedBytes = await fs.readFile(await verifiedDownload.path());
  assert.equal(verifiedBytes.subarray(0, 5).toString('ascii'), '%PDF-');
  const verifiedDoc = await pdfjsLib.getDocument({ data: new Uint8Array(verifiedBytes), disableWorker: true }).promise;
  const verifiedPage = await verifiedDoc.getPage(1);
  const verifiedText = (await verifiedPage.getTextContent()).items.map(item => ('str' in item ? item.str : '')).join(' ');
  assert.match(verifiedText, /verified-snapshot-acceptance/);
  assert.match(await page.getByRole('status').filter({ hasText: /verified its sha-256 digest/i }).innerText(), /downloaded the PDF/i);

  const oversizedRow = historyRows.nth(2);
  const oversizedDownload = page.waitForEvent('download', { timeout: 1000 }).then(() => true, () => false);
  await oversizedRow.getByRole('button', { name: /verify & save pdf/i }).click();
  await page.getByRole('alert').filter({ hasText: /too large to export as one pdf/i }).waitFor();
  assert.equal(await oversizedDownload, false, 'an oversized report must show an error and must not produce a PDF');
  console.log(`PASS report PDF: ${document.numPages} pages, mixed-script and long-token input, verified digest gate, size-limit error and download feedback.`);
} finally {
  await browser.close();
}
