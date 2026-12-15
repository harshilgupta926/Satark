// Browser test for /evidence-assistant. SATARK_WEB_URL=http://127.0.0.1:3700 node tests/evidence-assistant.e2e.mjs
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { chromium } from 'playwright';

const base = (process.env.SATARK_WEB_URL || 'http://127.0.0.1:3700').replace(/\/$/, '');
const browser = await chromium.launch();
let failures = 0;
for (const viewport of [{ width: 1280, height: 900, name: 'desktop' }, { width: 375, height: 800, name: 'mobile' }]) {
  const context = await browser.newContext({ viewport, acceptDownloads: true });
  const page = await context.newPage();
  const problems = [];
  page.on('pageerror', e => problems.push('pageerror ' + e.message));
  page.on('console', m => { if (m.type() === 'error') problems.push('console ' + m.text()); });
  try {
    await page.goto(base + '/evidence-assistant', { waitUntil: 'networkidle' });
    assert.equal(await page.locator('h1').innerText().then(t => /evidence/i.test(t)), true, 'heading');
    // Questions are disabled until evidence exists.
    assert.equal(await page.getByLabel('Your question').isDisabled(), true);

    // Upload a file: a small CSV plus a refused binary.
    const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'ea-'));
    const csv = path.join(tmp, 'statement.csv'); await fs.writeFile(csv, 'Date,Description,Debit\n12/12/2026,UPI/pay@okbank,2500.00\n');
    const bin = path.join(tmp, 'photo.png'); await fs.writeFile(bin, Buffer.from([0x89, 0x50, 0x4e, 0x47]));
    await page.locator('#ev-files').setInputFiles([csv, bin]);
    await page.getByText('statement.csv').first().waitFor();
    assert.match(await page.locator('.error-message').innerText(), /photo\.png/);

    // Sample case, answers with source links, abstention.
    await page.getByRole('button', { name: 'Try a sample case' }).click();
    await page.getByText('whatsapp-chat.txt').first().waitFor();
    await page.getByLabel('Your question').fill('How much money was transferred?');
    await page.getByRole('button', { name: 'Ask', exact: true }).click();
    await page.getByText('49,999').first().waitFor();
    await page.getByLabel('Your question').fill('What is the suspect’s blood group?');
    await page.getByRole('button', { name: 'Ask', exact: true }).click();
    await page.getByText('SATARK would rather say nothing than guess.').waitFor();
    await page.locator('.qa-answer .evidence-chip').first().click();
    await page.locator('.source-viewer mark').waitFor();
    assert.match(await page.locator('.source-viewer mark').innerText(), /49,999|Rs/);
    await page.getByRole('button', { name: 'Close' }).click();
    await page.getByRole('button', { name: 'Summarise the evidence' }).click();
    await page.getByText('Summary — quoted from the evidence').waitFor();

    // Draft, review, approve.
    await page.getByRole('button', { name: 'Draft the report' }).click();
    await page.getByText('Draft — not reviewed').waitFor();
    assert.match(await page.getByText(/Self-check:/).innerText(), /100% valid/);
    await page.getByRole('button', { name: 'Submit for review' }).click();
    await page.getByText('In review', { exact: true }).waitFor();
    const approveReport = page.getByRole('button', { name: /^Approve report/ });
    assert.equal(await approveReport.isDisabled(), true, 'cannot approve with undecided items');
    // No reviewer name: refused with a message.
    await page.getByRole('button', { name: 'Approve section' }).first().click();
    await page.getByText('Enter the reviewer’s name first.').waitFor();
    await page.getByLabel('Reviewer name').fill('Asha Rao');
    const sections = await page.getByRole('button', { name: 'Approve section' }).count();
    for (let i = 0; i < sections; i += 1) await page.getByRole('button', { name: 'Approve section' }).nth(i).click();
    await page.waitForFunction(() => ![...document.querySelectorAll('button')].some(b => /^Approve report \(\d+ undecided\)/.test(b.textContent || '')));
    await page.getByRole('button', { name: /^Approve report/ }).click();
    await page.getByText('Approved', { exact: true }).waitFor();

    // Export is named as approved and contains the sign-off.
    const [download] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Download approved report (HTML)' }).click()]);
    assert.equal(download.suggestedFilename(), 'report.html');
    const html = await fs.readFile(await download.path(), 'utf8');
    assert.match(html, /Approved by Asha Rao/);
    assert.ok(!/<script/i.test(html));

    // Editing is blocked after approval; reopening as a draft invalidates it.
    assert.equal(await page.getByRole('button', { name: 'Edit', exact: true }).count(), 0);
    await page.getByRole('button', { name: 'Reopen as draft' }).click();
    await page.getByText('Draft — not reviewed').waitFor();
    const [draftDownload] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Download draft (Markdown)' }).click()]);
    assert.equal(draftDownload.suggestedFilename(), 'DRAFT-report.md');
    assert.match(await fs.readFile(await draftDownload.path(), 'utf8'), /NOT APPROVED/);

    // Edit a line, then removing evidence clears outputs.
    await page.getByRole('button', { name: 'Edit', exact: true }).first().click();
    await page.getByLabel('Edit line').fill('Reviewer wording.');
    await page.getByRole('button', { name: 'Save' }).click();
    await page.getByText('(edited, not checked against the source)').first().waitFor();

    // Accuracy check.
    await page.getByRole('button', { name: 'Run the sample test' }).click();
    await page.getByText(/Correct answers 100%/).waitFor();

    await page.getByRole('button', { name: 'Remove' }).first().click();
    await page.getByText('Evidence changed, so earlier answers and the report were cleared.').waitFor();
    assert.equal(await page.getByText('Self-check:').count(), 0);

    const overflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 1);
    assert.equal(overflow, false, 'horizontal overflow');
    assert.deepEqual(problems, [], 'console or page errors');
    await page.screenshot({ path: path.join(process.env.EA_SHOTS || os.tmpdir(), `evidence-${viewport.name}.png`), fullPage: true });
    console.log('PASS', viewport.name);
  } catch (error) {
    failures += 1;
    console.log('FAIL', viewport.name, error.message.split('\n')[0], problems.slice(0, 3));
    await page.screenshot({ path: path.join(process.env.EA_SHOTS || os.tmpdir(), `evidence-fail-${viewport.name}.png`), fullPage: true }).catch(() => {});
  }
  await context.close();
}
await browser.close();
process.exit(failures ? 1 : 0);
