import test from 'node:test';
import assert from 'node:assert/strict';
import { inspectMedia, classifyPayload } from '../src/lib/media-guard.mjs';
import { scanBuffer } from '../src/lib/file-guard.mjs';

const bytes = (...parts) => {
  const arrays = parts.map(p => typeof p === 'string' ? Uint8Array.from(p, c => c.charCodeAt(0)) : Uint8Array.from(p));
  const out = new Uint8Array(arrays.reduce((n, a) => n + a.length, 0)); let o = 0;
  for (const a of arrays) { out.set(a, o); o += a.length; }
  return out;
};
// Minimal well-formed JPEG: SOI, SOF0 (width x height), SOS, a little entropy data, EOI.
const jpeg = (w = 64, h = 48) => bytes([0xff, 0xd8], [0xff, 0xc0, 0, 11, 8, h >> 8, h & 255, w >> 8, w & 255, 1, 1, 0x11, 0],
  [0xff, 0xda, 0, 8, 1, 1, 0, 0, 63, 0], [0x12, 0x34, 0xff, 0x00, 0x56], [0xff, 0xd9]);
const crcTable = Array.from({ length: 256 }, (_, n) => { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; return c >>> 0; });
const crc = (b) => { let c = 0xffffffff; for (const x of b) c = crcTable[(c ^ x) & 255] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };
const be32 = (n) => [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255];
const chunk = (type, data) => { const body = bytes(type, data); return bytes(be32(data.length), body, be32(crc(body))); };
const png = (w = 16, h = 16) => bytes('\x89PNG\r\n\x1a\n', chunk('IHDR', [...be32(w), ...be32(h), 8, 2, 0, 0, 0]), chunk('IDAT', [1, 2, 3]), chunk('IEND', []));
const zip = bytes('PK\x03\x04', new Array(26).fill(0), 'PK\x05\x06', new Array(18).fill(0));
const codes = (r) => r.findings.map(f => f.code);

test('clean JPEG and PNG have no findings', () => {
  assert.deepEqual(inspectMedia(jpeg()).findings, []);
  assert.deepEqual(inspectMedia(png()).findings, []);
});

test('a ZIP archive glued after a JPEG is a high finding', () => {
  const r = inspectMedia(bytes(jpeg(), zip));
  assert.equal(r.container, 'jpeg');
  assert.ok(r.findings.some(f => f.code === 'MEDIA_DATA_AFTER_END' && f.severity === 'high' && /ZIP/.test(f.detail)));
});

test('script code after a PNG is a high finding', () => {
  const r = inspectMedia(bytes(png(), '<?php system($_GET["c"]); ?>'));
  assert.ok(r.findings.some(f => f.code === 'MEDIA_DATA_AFTER_END' && f.severity === 'high'));
});

test('a phone-style second JPEG after the first is only informational', () => {
  const r = inspectMedia(bytes(jpeg(), jpeg()));
  assert.deepEqual(r.findings.map(f => f.severity), ['info']);
});

test('PHP hidden inside JPEG metadata is found', () => {
  const comment = '<?php eval(base64_decode($_POST["x"])); ?>';
  const com = bytes([0xff, 0xfe, 0, comment.length + 2], comment);
  const j = jpeg();
  const r = inspectMedia(bytes(j.subarray(0, 2), com, j.subarray(2)));
  assert.ok(codes(r).includes('MEDIA_EMBEDDED_CODE'));
});

test('a huge claimed size is a decompression bomb', () => {
  assert.ok(codes(inspectMedia(png(50000, 50000))).includes('MEDIA_DECOMPRESSION_BOMB'));
  assert.ok(codes(inspectMedia(jpeg(65000, 65000))).includes('MEDIA_DECOMPRESSION_BOMB'));
});

test('broken PNG chunk lengths and checksums are reported', () => {
  const p = png(); p[8 + 3] = 0xff; // IHDR length now runs past the end
  assert.ok(codes(inspectMedia(p)).includes('MEDIA_MALFORMED_STRUCTURE'));
});

test('SVG scripts and event handlers are high findings; plain SVG is clean', () => {
  const evil = '<svg xmlns="http://www.w3.org/2000/svg" onload="fetch(\'//x.test\')"><script>alert(1)</script></svg>';
  const r = inspectMedia(bytes(evil));
  assert.equal(r.container, 'svg');
  assert.ok(r.findings.some(f => f.code === 'SVG_ACTIVE_CONTENT' && f.severity === 'high'));
  assert.deepEqual(inspectMedia(bytes('<svg xmlns="http://www.w3.org/2000/svg"><circle r="4"/></svg>')).findings, []);
});

test('an MP4 box running past the end is reported; data after the last box is classified', () => {
  const ftyp = bytes(be32(16), 'ftypisom', [0, 0, 2, 0]);
  const moov = bytes(be32(8), 'moov');
  assert.deepEqual(inspectMedia(bytes(ftyp, moov)).findings, []);
  assert.ok(codes(inspectMedia(bytes(ftyp, be32(9999), 'moov'))).includes('MEDIA_MALFORMED_STRUCTURE'));
  assert.ok(inspectMedia(bytes(ftyp, moov, zip)).findings.some(f => f.severity === 'high'));
});

test('payload classification', () => {
  assert.equal(classifyPayload(bytes('MZ\x90\x00')).kind, 'program');
  assert.equal(classifyPayload(new Uint8Array(64)).kind, 'padding');
});

test('File Guard reports a picture with a hidden archive as suspicious', async () => {
  const data = bytes(jpeg(), zip);
  const report = await scanBuffer(data.buffer, 'holiday.jpg');
  assert.ok(report.signals.some(s => s.code === 'MEDIA_DATA_AFTER_END'));
  assert.equal(report.risk_level, 'high');
  const clean = await scanBuffer(jpeg().buffer, 'holiday.jpg');
  assert.equal(clean.risk_level, 'low');
});
