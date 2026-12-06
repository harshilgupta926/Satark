import test from 'node:test';
import assert from 'node:assert/strict';
import { parseEml } from '../src/lib/eml-parser.mjs';

test('parseEml extracts headers, SPF/DKIM/DMARC, Reply-To mismatch, and URLs', () => {
  const sample = [
    'From: Security Team <alerts@trusted-bank.example>',
    'Reply-To: attacker@evil-domain.test',
    'Subject: Urgent account verification',
    'Authentication-Results: mx.example; spf=fail; dkim=fail; dmarc=fail',
    '',
    '<html><body>Please verify at https://evil-domain.test/login immediately.</body></html>',
  ].join('\r\n');

  const res = parseEml(sample);
  assert.equal(res.ok, true);
  assert.equal(res.fromDomain, 'trusted-bank.example');
  assert.equal(res.replyToDomain, 'evil-domain.test');
  assert.equal(res.replyToMismatch, true);
  assert.deepEqual(res.authResults, { spf: 'fail', dkim: 'fail', dmarc: 'fail' });
  assert.deepEqual(res.urls, ['https://evil-domain.test/login']);
  assert.equal(res.cues.length, 4);
  assert.match(res.bodyText, /Urgent account verification/);
});

test('parseEml rejects empty input', () => {
  const res = parseEml('   ');
  assert.equal(res.ok, false);
});
