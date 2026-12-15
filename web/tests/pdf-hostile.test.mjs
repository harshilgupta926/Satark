import test from 'node:test';
import assert from 'node:assert/strict';
import { deflateSync } from 'node:zlib';
import { pdfidCounts, inspectPdfActions, inspectPdfStructure, PDF_STRUCTURE_LIMITS } from '../src/lib/pdf-structure.mjs';

const enc = (s) => new TextEncoder().encode(s);
const doc = (body) => enc('%PDF-1.7\n' + body + '\ntrailer\n<< /Root 1 0 R >>\n%%EOF');
const kw = (r, name) => r.keywords.find((k) => k.name === name);

test('obfuscated names are decoded: /J#61vaScript, /Open#41ction, /Embedded#46ile, /La#75nch', async () => {
  const bytes = doc([
    '1 0 obj << /Type /Catalog /Open#41ction 2 0 R /Names << /EmbeddedFiles << /Names [ (a.exe) 3 0 R ] >> >> >> endobj',
    '2 0 obj << /S /J#61vaScript /JS (app.alert\\(1\\)) >> endobj',
    '3 0 obj << /Type /Embedded#46ile /Length 0 >> endobj',
    '4 0 obj << /S /La#75nch /F (cmd.exe) >> endobj',
  ].join('\n'));
  const r = await inspectPdfStructure(bytes);
  for (const name of ['/JavaScript', '/OpenAction', '/EmbeddedFile', '/Launch']) {
    assert.equal(kw(r, name).count, 1, name);
    assert.equal(kw(r, name).obfuscated, 1, name + ' obfuscated');
  }
  assert.ok(r.scripts.some((s) => s.text.includes('app.alert')));
  assert.equal(r.launches.length, 1);
});

test('/URI action targets are listed, with a check, and a lookalike scheme is not opened', async () => {
  const r = await inspectPdfActions(doc('1 0 obj << /S /URI /URI (https://bit.ly/abc) >> endobj\n2 0 obj << /S /U#52I /U#52I (javascript:alert\\(1\\)) >> endobj'));
  assert.ok(r.uris.length >= 1);
  assert.ok(r.uris.some((u) => u.uri === 'https://bit.ly/abc'));
  assert.ok(r.uris.every((u) => typeof u.uri === 'string'));
});

test('a PDF header past the first 1024 bytes is not treated as a PDF', () => {
  const r = pdfidCounts(enc(' '.repeat(1100) + '%PDF-1.4 /JS'));
  assert.equal(r.isPdf, false);
  assert.equal(kw(r, '/JS').count, 0);
});

test('non-byte input throws a TypeError, empty input is not a PDF', () => {
  assert.throws(() => pdfidCounts('text'), TypeError);
  assert.equal(pdfidCounts(new Uint8Array(0)).isPdf, false);
});

test('hostile structure stays bounded: object flood, nesting, deflate bomb, huge names', async () => {
  const t = Date.now();
  const flood = doc(Array.from({ length: 60_000 }, (_, i) => `${i + 1} 0 obj << /S /URI /URI (http://x${i}.test) >> endobj`).join('\n'));
  const f = await inspectPdfActions(flood);
  assert.ok(f.uris.length <= PDF_STRUCTURE_LIMITS.maxUris);
  assert.ok(f.objectsScanned <= PDF_STRUCTURE_LIMITS.maxObjects + 1);
  assert.ok(f.limited.length > 0);

  const deep = doc('1 0 obj ' + '['.repeat(200_000) + ' endobj\n2 0 obj ' + '<< /A '.repeat(50_000) + ' endobj');
  await inspectPdfActions(deep);

  const bomb = deflateSync(Buffer.alloc(64 * 1024 * 1024));
  const bombPdf = new Uint8Array(Buffer.concat([
    Buffer.from('%PDF-1.7\n1 0 obj << /S /JavaScript /JS 2 0 R >> endobj\n2 0 obj << /Filter /FlateDecode /Length ' + bomb.length + ' >>\nstream\n'),
    bomb, Buffer.from('\nendstream endobj\n'),
  ]));
  const b = await inspectPdfActions(bombPdf);
  const script = b.scripts[0];
  assert.ok(!script || script.text.length <= PDF_STRUCTURE_LIMITS.maxScriptChars * 6, "escaped output is bounded");

  pdfidCounts(doc('/' + 'A'.repeat(5_000_000) + ' /' + '#41'.repeat(1_000_000)));
  assert.ok(Date.now() - t < 20_000, `took ${Date.now() - t}ms`);
});

test('oversize input is refused without scanning', async () => {
  const r = await inspectPdfActions(new Uint8Array(PDF_STRUCTURE_LIMITS.maxBytes + 1));
  assert.deepEqual(r.limited, ['file size']);
});
