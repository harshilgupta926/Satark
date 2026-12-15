import test from 'node:test';
import assert from 'node:assert/strict';
import { parseEml } from '../src/lib/eml-parser.mjs';
import { listHeaders, analyzeHeaderSet, parseReceived } from '../src/lib/email-headers.mjs';
import { parseMsgWithHashes } from '../src/lib/msg-parser.mjs';

const mail = (headers, body = 'hello') => headers.join('\r\n') + '\r\n\r\n' + body;

test('SPF/DKIM/DMARC: worst result wins across signatures and headers', () => {
  const p = parseEml(mail([
    'From: A <a@bank.test>',
    'Authentication-Results: mx.test; spf=pass smtp.mailfrom=bank.test; dkim=pass header.d=bank.test; dkim=fail header.d=evil.test; dmarc=pass',
    'Authentication-Results: other.test; dmarc=fail (p=none)',
  ]));
  assert.deepEqual(p.authResults, { spf: 'pass', dkim: 'fail', dmarc: 'fail' });
  assert.ok(p.cues.some(c => /DKIM=fail/.test(c)));
});

test('missing Authentication-Results is unknown; softfail is a cue', () => {
  assert.deepEqual(parseEml(mail(['From: a@bank.test'])).authResults, { spf: 'unknown', dkim: 'unknown', dmarc: 'unknown' });
  const p = parseEml(mail(['From: a@bank.test', 'Authentication-Results: x; spf=softfail; dkim=none']));
  assert.equal(p.authResults.spf, 'softfail');
  assert.ok(p.cues.some(c => /SPF=softfail/.test(c)));
});

test('a mechanism name inside another token is not read as a result', () => {
  const p = parseEml(mail(['From: a@bank.test', 'Authentication-Results: x; x-spf=pass; header.dkim=pass; dmarc=none']));
  assert.equal(p.authResults.spf, 'unknown');
  assert.equal(p.authResults.dmarc, 'none');
});

test('display-name domain spoof and Reply-To / Return-Path mismatches', () => {
  const spoof = parseEml(mail(['From: "security@sbi.co.in" <x@evil.test>', 'Reply-To: help@sbi.co.in']));
  assert.ok(spoof.displaySpoof);
  const bad = parseEml(mail(['From: a@bank.test', 'Reply-To: b@gmail.test', 'Return-Path: <c@bounce.test>']));
  assert.equal(bad.replyToMismatch, true);
  assert.equal(bad.returnPathMismatch, true);
  const ok = parseEml(mail(['From: a@bank.test', 'Reply-To: b@bank.test', 'Return-Path: <a@bank.test>']));
  assert.equal(ok.replyToMismatch, false);
  assert.equal(ok.returnPathMismatch, false);
});

test('RFC 2047 encoded From name cannot hide a domain; encoded subject is decoded', () => {
  const name = Buffer.from('"help@sbi.co.in"').toString('base64');
  const subj = Buffer.from('Verify now').toString('base64');
  const p = parseEml(mail([`From: =?UTF-8?B?${name}?= <x@evil.test>`, `Subject: =?utf-8?B?${subj}?=`]));
  assert.ok(p.displaySpoof, 'decoded display name shows the other domain');
  assert.equal(p.subject, 'Verify now');
});

test('right-to-left override in an attachment name is risky', () => {
  const p = parseEml(mail(
    ['From: a@b.test', 'Content-Type: multipart/mixed; boundary=B1'],
    '--B1\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B1\r\nContent-Disposition: attachment; filename="invoice‮fdp.exe.txt"\r\nContent-Type: text/plain\r\n\r\nx\r\n--B1--',
  ));
  assert.equal(p.attachments.length, 1);
  assert.equal(p.attachments[0].riskyExtension, true);
});

test('huge and hostile input stays bounded', () => {
  const t = Date.now();
  parseEml('Subject: ' + 'x'.repeat(4_000_000));
  parseEml(Array.from({ length: 100_000 }, (_, i) => `X-H${i}: v`).join('\r\n') + '\r\n\r\nbody');
  let nested = 'x';
  for (let i = 0; i < 50; i++) nested = `--B${i}\r\nContent-Type: multipart/mixed; boundary=B${i + 1}\r\n\r\n${nested}\r\n--B${i}--`;
  parseEml('Content-Type: multipart/mixed; boundary=B0\r\n\r\n' + nested);
  const many = Array.from({ length: 20_000 }, () => '--B\r\nContent-Type: text/plain\r\n\r\nhi').join('\r\n') + '\r\n--B--';
  const p = parseEml('Content-Type: multipart/mixed; boundary=B\r\n\r\n' + many);
  assert.equal(p.ok, true);
  assert.ok(p.attachments.length <= 20);
  assert.ok(Date.now() - t < 8000, `took ${Date.now() - t}ms`);
  assert.equal(parseEml('').ok, false);
  assert.equal(parseEml(null).ok, false);
  assert.equal(parseEml(' \n ').ok, false);
});

test('malformed headers do not throw', () => {
  assert.deepEqual(listHeaders(null), []);
  assert.doesNotThrow(() => analyzeHeaderSet(listHeaders('garbage\n:novalue\nReceived: \nReceived: from\nARC-Authentication-Results: i=x; spf=\n')));
  assert.doesNotThrow(() => parseReceived('from ' + 'a'.repeat(100_000)));
  assert.equal(listHeaders('A: 1\n'.repeat(1000)).length <= 400, true);
});

test('invalid .msg input is rejected without throwing', async () => {
  assert.equal((await parseMsgWithHashes(null)).ok, false);
  const bogus = new Uint8Array(2048);
  bogus.set([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]);
  assert.equal((await parseMsgWithHashes(bogus.buffer)).ok, false);
});
