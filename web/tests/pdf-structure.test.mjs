import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { pdfidCounts, inspectPdfActions, inspectPdfStructure, escapeForDisplay, PDFID_KEYWORDS, PDF_STRUCTURE_LIMITS } from '../src/lib/pdf-structure.mjs';
import { buildPdf, pdfStructureFixtures } from './fixtures/pdf-structure-fixtures.mjs';

const fixtures = pdfStructureFixtures();
const count = (result, name) => result.keywords.find(k => k.name === name);

test('counts every pdfid keyword in pdfid order, plus /Colors > 2^24', () => {
  const result = pdfidCounts(fixtures['benign-text.pdf']);
  assert.equal(result.isPdf, true);
  assert.equal(result.header, '%PDF-1.7');
  assert.deepEqual(result.keywords.map(k => k.name), [...PDFID_KEYWORDS, '/Colors > 2^24']);
  assert.deepEqual(count(result, 'obj'), { name: 'obj', count: 5, obfuscated: 0 });
  assert.equal(count(result, '/Page').count, 1);
  assert.equal(count(result, '/JS').count, 0);
});

test('hex-obfuscated names are decoded and counted separately', () => {
  const result = pdfidCounts(fixtures['js-hex-obfuscated.pdf']);
  assert.deepEqual(count(result, '/JS'), { name: '/JS', count: 1, obfuscated: 1 });
  assert.deepEqual(count(result, '/JavaScript'), { name: '/JavaScript', count: 1, obfuscated: 1 });
  assert.deepEqual(count(result, '/OpenAction'), { name: '/OpenAction', count: 1, obfuscated: 1 });
});

test('matching is exact and case-sensitive, like pdfid', () => {
  const result = pdfidCounts(fixtures['case-and-escapes.pdf']);
  assert.equal(count(result, '/JavaScript').count, 1, '/javascript and /JavaScriptX are not /JavaScript');
  assert.equal(count(result, '/Page').count, 1, '/Page#73 decodes to /Pages');
});

test('rare keywords and the /Colors check are counted', () => {
  const result = pdfidCounts(fixtures['rare-keywords.pdf']);
  for (const name of ['/Encrypt', '/AcroForm', '/JBIG2Decode', '/RichMedia', '/XFA']) assert.equal(count(result, name).count, 1, name);
  assert.equal(count(result, '/Colors > 2^24').count, 1, 'only the value above 2^24 counts');
});

test('a file without a PDF header in the first 1024 bytes gets no counts', () => {
  const result = pdfidCounts(new TextEncoder().encode('obj endobj /JS /JavaScript'));
  assert.equal(result.isPdf, false);
  assert.ok(result.keywords.every(k => k.count === 0));
});

test('scripts are pulled from strings, hex strings, Flate streams and object streams as plain text', async () => {
  for (const name of ['openaction-js.pdf', 'js-stream-flate.pdf', 'js-hex-obfuscated.pdf', 'objstm-js-uri.pdf', 'damaged-flate.pdf']) {
    const { scripts } = await inspectPdfActions(fixtures[name]);
    assert.ok(scripts.some(s => s.text.includes("app.alert('test')")), name);
  }
  const { scripts } = await inspectPdfActions(fixtures['js-stream-flate.pdf']);
  assert.equal(scripts[0].source, 'stream');
  assert.ok(scripts[0].text.includes('<script>'), 'markup stays as text; the page renders it as a text node');
  const damaged = await inspectPdfActions(fixtures['damaged-flate.pdf']);
  assert.match(damaged.scripts[0].note, /damaged/);
});

test('launch targets are listed and never opened', async () => {
  const { launches } = await inspectPdfActions(fixtures['launch-missing-file.pdf']);
  assert.equal(launches.length, 1);
  assert.deepEqual(launches[0].targets.map(t => t.label), ['File', 'Win file', 'Win parameters']);
  assert.equal(launches[0].targets[0].text, 'satark-test-missing-file.txt');
});

test('link targets go through the local URL check', async () => {
  const { uris } = await inspectPdfActions(fixtures['uri-lookalike.pdf']);
  assert.equal(uris.length, 3);
  const lookalike = uris[0];
  assert.ok(lookalike.check.findings.some(f => /PAYPAL/.test(f.title)));
  assert.equal(uris[1].uri, 'https://example.org/indirect', 'indirect /URI strings are resolved');
  assert.equal(uris[2].check.ok, false, 'mailto: is listed but not inspected as a web link');
  const benign = await inspectPdfActions(fixtures['benign-link.pdf']);
  assert.deepEqual(benign.uris.map(u => [u.uri, u.check.findings.length]), [['https://example.org/docs', 0]]);
});

test('benign documents have no actions', async () => {
  for (const name of ['benign-text.pdf', 'benign-multipage-flate.pdf', 'benign-form.pdf', 'embedded-file.pdf']) {
    const result = await inspectPdfActions(fixtures[name]);
    assert.deepEqual([result.uris, result.launches, result.scripts, result.limited], [[], [], [], []], name);
  }
});

test('control and bidi characters come back as visible escapes', async () => {
  const { scripts } = await inspectPdfActions(fixtures['case-and-escapes.pdf']);
  assert.equal(scripts[0].text, 'app \\u202etest');
  assert.equal(escapeForDisplay('a\u0000b\u2028c', 100).text, 'a\\u0000b\\u2028c');
  const long = escapeForDisplay('x'.repeat(50), 10);
  assert.deepEqual(long, { text: 'x'.repeat(10), truncated: true });
});

test('lists and script text are bounded', async () => {
  const objects = ['<< /Type /Catalog >>'];
  for (let i = 0; i < 40; i++) objects.push(`<< /S /URI /URI (https://example.org/${i}) >>`);
  objects.push(`<< /S /JavaScript /JS (${'a'.repeat(PDF_STRUCTURE_LIMITS.maxScriptChars + 100)}) >>`);
  const result = await inspectPdfStructure(buildPdf(objects));
  assert.equal(result.uris.length, PDF_STRUCTURE_LIMITS.maxUris);
  assert.ok(result.limited.includes('links'));
  assert.equal(result.scripts[0].text.length, PDF_STRUCTURE_LIMITS.maxScriptChars);
  assert.equal(result.scripts[0].truncated, true);
});

test('the document page shows the structure check as signals, renders script as text and keeps it bounded', async () => {
  const source = await readFile(new URL('../src/app/pdf-review/page.tsx', import.meta.url), 'utf8');
  assert.ok(source.includes("await import('../../lib/pdf-structure.mjs')"));
  assert.ok(source.includes('These are structural signals, not a verdict.'));
  assert.ok(!source.includes('dangerouslySetInnerHTML'), 'script text must never be injected as markup');
  assert.ok(!/\beval\(|new Function\(/.test(source));
  const lib = await readFile(new URL('../src/lib/pdf-structure.mjs', import.meta.url), 'utf8');
  assert.ok(!/\beval\(|new Function\(|fetch\(/.test(lib), 'the structure check never runs or sends document content');
});
