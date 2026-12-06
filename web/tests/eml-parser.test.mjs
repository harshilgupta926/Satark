import test from 'node:test';
import assert from 'node:assert/strict';
import { parseEml } from '../src/lib/eml-parser.mjs';

test('parseEml extracts headers, SPF/DKIM/DMARC, Reply-To mismatch, attachments, display-name spoof, and URLs', () => {
  const sample = [
    'From: "alerts@bank.example" <spoof@attacker-relay.test>',
    'Reply-To: attacker@evil-domain.test',
    'Return-Path: <bounce@other-relay.test>',
    'Subject: Urgent account verification',
    'Authentication-Results: mx.example; spf=fail; dkim=fail; dmarc=fail',
    '',
    'Content-Disposition: attachment; filename="invoice_update.ps1"',
    '<html><body>Please verify at https://evil-domain.test/login immediately.</body></html>',
  ].join('\r\n');

  const res = parseEml(sample);
  assert.equal(res.ok, true);
  assert.equal(res.fromDomain, 'bank.example');
  assert.equal(res.replyToDomain, 'evil-domain.test');
  assert.equal(res.replyToMismatch, true);
  assert.equal(res.returnPathMismatch, true);
  assert.ok(res.displaySpoof);
  assert.deepEqual(res.authResults, { spf: 'fail', dkim: 'fail', dmarc: 'fail' });
  assert.equal(res.attachments.length, 1);
  assert.equal(res.attachments[0].riskyExtension, true);
  assert.deepEqual(res.urls, ['https://evil-domain.test/login']);
  assert.ok(res.cues.length >= 6);
  assert.match(res.authBoundaryNote, /not independently verified/i);
  assert.match(res.bodyText, /Urgent account verification/);
});

test('parseEml rejects empty input', () => {
  const res = parseEml('   ');
  assert.equal(res.ok, false);
});
