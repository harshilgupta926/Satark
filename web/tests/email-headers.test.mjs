import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { parseEml, parseEmlWithHashes } from '../src/lib/eml-parser.mjs';
import { analyzeReceivedChain, parseReceived } from '../src/lib/email-headers.mjs';
import { analyzeLocally } from '../src/lib/local-analysis.mjs';
import { MAX_MSG_BYTES, parseMsgWithHashes } from '../src/lib/msg-parser.mjs';

// All fixtures are synthetic and use reserved .test domains and documentation IP ranges.
const fixture = name => readFile(new URL(`./fixtures/email/${name}`, import.meta.url), 'utf8');
const ids = parsed => parsed.headerChecks.findings.map(f => f.id).sort();

test('forwarded internal mail raises no header alarms', async () => {
  const raw = await fixture('forwarded-internal.eml');
  const parsed = parseEml(raw);
  assert.equal(parsed.ok, true);
  assert.deepEqual(parsed.headerChecks.findings, []);
  assert.deepEqual(parsed.cues, []);
  const { received, arc, identity } = parsed.headerChecks;
  assert.equal(received.hops.length, 2);
  assert.equal(received.hops[0].ip, '10.20.4.17');
  assert.equal(received.hops[0].helo, 'laptop-17.corp.example.test');
  assert.equal(received.hops[1].gapSeconds, 3);
  assert.equal(received.firstExternal, null);
  assert.equal(arc.present, true);
  assert.deepEqual(arc.results.map(r => [r.spf, r.dkim, r.dmarc]), [['pass', 'pass', 'pass']]);
  assert.ok(identity.filter(row => row.field !== 'From').every(row => row.matchesFrom === true));
  const analysis = analyzeLocally(raw);
  assert.deepEqual(analysis.evidence.filter(e => e.category === 'email-mime'), []);
});

test('spoofed external mail shows identity mismatches and a suspicious hop', async () => {
  const raw = await fixture('spoofed-external.eml');
  const parsed = parseEml(raw);
  assert.equal(parsed.replyToMismatch, true);
  assert.equal(parsed.returnPathMismatch, true);
  assert.deepEqual(ids(parsed), ['helo-rdns-mismatch', 'message-id-domain']);
  const { received, messageId, identity } = parsed.headerChecks;
  assert.equal(received.hops[0].helo, 'mail.corp.example.test');
  assert.equal(received.hops[0].rdns, 'vps-203-0-113-9.cheaphost.test');
  assert.equal(received.hops[0].heloMismatch, true);
  assert.deepEqual(received.firstExternal, { index: 1, ip: '203.0.113.9', host: 'vps-203-0-113-9.cheaphost.test' });
  assert.equal(messageId.domain, 'bulk-sender.test');
  assert.deepEqual(identity.map(row => [row.field, row.matchesFrom]),
    [['From', null], ['Sender', null], ['Reply-To', false], ['Return-Path', false]]);
  for (const f of parsed.headerChecks.findings) assert.equal(f.severity, 'low');
  const mime = analyzeLocally(raw).evidence.filter(e => e.category === 'email-mime').map(e => e.label);
  for (const label of ['Reply-To domain differs from From domain', 'Return-Path domain differs from From domain',
    'Message-ID domain differs from From domain', 'Server name differs from its reverse-DNS name']) {
    assert.ok(mime.includes(label), label);
  }
});

test('out-of-order Received timestamps are flagged', async () => {
  const parsed = parseEml(await fixture('out-of-order.eml'));
  assert.deepEqual(ids(parsed), ['date-missing', 'received-out-of-order']);
  const hops = parsed.headerChecks.received.hops;
  assert.deepEqual(hops.map(h => h.gapSeconds), [null, -7190, 7220]);
  assert.deepEqual(parsed.headerChecks.received.outOfOrder, [2]);
});

test('Received parser handles Exim, qmail and Exchange styles and large gaps', () => {
  const exim = parseReceived('from [198.51.100.7] (helo=smtp.sender.test) by mx.example.test with esmtp; Thu, 10 Dec 2026 10:00:00 +0000');
  assert.equal(exim.ip, '198.51.100.7');
  assert.equal(exim.helo, 'smtp.sender.test');
  const qmail = parseReceived('from host-1.isp.test (HELO mail.brand.test) (198.51.100.8) by mx.example.test; Thu, 10 Dec 2026 10:00:00 +0000');
  assert.equal(qmail.helo, 'mail.brand.test');
  assert.equal(qmail.rdns, 'host-1.isp.test');
  assert.equal(qmail.ip, '198.51.100.8');
  const exchange = parseReceived('from EX1.corp.example.test (10.0.0.5) by EX2.corp.example.test (10.0.0.6) with Microsoft SMTP Server id 15.2; Thu, 10 Dec 2026 10:00:00 +0000');
  assert.equal(exchange.ip, '10.0.0.5');
  assert.equal(exchange.heloMismatch, undefined);
  const chain = analyzeReceivedChain([
    'from b.relay.test (b.relay.test [198.51.100.2]) by mx.example.test; Fri, 11 Dec 2026 10:00:00 +0000',
    'from a.sender.test (a.sender.test [198.51.100.1]) by b.relay.test; Thu, 10 Dec 2026 10:00:00 +0000',
  ]);
  assert.deepEqual(chain.largeGaps, [2]);
  assert.equal(chain.firstExternal.ip, '198.51.100.1');
});

test('ARC failures, a broken ARC chain and a differing Sender are reported', () => {
  const parsed = parseEml([
    'ARC-Seal: i=1; cv=fail; d=list.example.test',
    'ARC-Authentication-Results: i=1; list.example.test; spf=fail; dkim=pass; dmarc=fail',
    'From: news@brand.example.test',
    'Sender: list@mailer.test',
    'Date: Thu, 10 Dec 2026 10:00:00 +0000',
    'Subject: Weekly update',
    '',
    'SYNTHETIC TEST MESSAGE.',
  ].join('\r\n'));
  assert.deepEqual(ids(parsed), ['arc-chain-fail', 'arc-fail', 'sender-differs']);
  assert.equal(parsed.headerChecks.findings.find(f => f.id === 'arc-fail').severity, 'medium');
});

// Builds a synthetic Outlook .msg at test time with the CFB writer that ships in
// @kenjiuno/msgreader (Apache-2.0). No third-party .msg sample is used.
const require = createRequire(import.meta.url);
const { burn } = require('@kenjiuno/msgreader/lib/Burner');
const ROOT = 5;
const DIR = 1;
const DOC = 2;
const utf16 = text => Uint8Array.from(Buffer.from(text + '\0', 'utf16le'));

function buildMsg({ props, attachments = [] }) {
  const entries = [{ name: 'Root Entry', type: ROOT, children: [], length: 0 }];
  const add = (parent, entry) => { entries[parent].children.push(entries.length); entries.push(entry); return entries.length - 1; };
  const doc = (parent, name, bytes) => add(parent, { name, type: DOC, binaryProvider: () => bytes, length: bytes.length });
  doc(0, '__properties_version1.0', new Uint8Array(32));
  for (const [tag, text] of Object.entries(props)) doc(0, `__substg1.0_${tag}001F`, utf16(text));
  attachments.forEach((att, i) => {
    const folder = add(0, { name: `__attach_version1.0_#${String(i).padStart(8, '0')}`, type: DIR, children: [], length: 0 });
    doc(folder, '__properties_version1.0', new Uint8Array(8));
    doc(folder, '__substg1.0_3707001F', utf16(att.name));
    doc(folder, '__substg1.0_370E001F', utf16(att.mime));
    doc(folder, '__substg1.0_37010102', att.bytes);
  });
  const out = burn(entries);
  return out.buffer.slice(out.byteOffset, out.byteOffset + out.byteLength);
}

test('Outlook .msg with transport headers matches the .eml structure', async () => {
  const headers = (await fixture('spoofed-external.eml')).split(/\r?\n\r?\n/)[0];
  const payload = Buffer.from('SYNTHETIC attachment bytes', 'utf8');
  const msg = buildMsg({
    props: {
      '0037': 'Salary account update needed',
      '0C1A': 'Payroll Team',
      '0C1F': 'payroll@corp.example.test',
      '1000': 'SYNTHETIC TEST MESSAGE. Confirm your salary account at https://payout-help.test/form today.',
      '007D': headers,
    },
    attachments: [{ name: 'salary-form.pdf.exe', mime: 'application/octet-stream', bytes: new Uint8Array(payload) }],
  });
  const fromMsg = await parseMsgWithHashes(msg);
  const fromEml = await parseEmlWithHashes(await fixture('spoofed-external.eml'));
  assert.equal(fromMsg.ok, true, fromMsg.error);
  assert.equal(fromMsg.sourceFormat, 'msg');
  for (const key of ['from', 'replyTo', 'returnPath', 'subject', 'fromDomain', 'replyToMismatch', 'returnPathMismatch', 'authResults']) {
    assert.deepEqual(fromMsg[key], fromEml[key], key);
  }
  assert.deepEqual(fromMsg.headerChecks, fromEml.headerChecks);
  assert.deepEqual(fromMsg.urls, ['https://payout-help.test/form']);
  assert.equal(fromMsg.attachments.length, 1);
  assert.equal(fromMsg.attachments[0].filename, 'salary-form.pdf.exe');
  assert.equal(fromMsg.attachments[0].riskyExtension, true);
  assert.equal(fromMsg.attachments[0].sizeBytes, payload.length);
  assert.match(fromMsg.attachments[0].sha256, /^[0-9a-f]{64}$/);
  assert.ok(fromMsg.cues.some(c => /Attachment extension cue/.test(c)));
  assert.equal('_attachmentBytes' in fromMsg, false);
});

test('Outlook .msg without transport headers rebuilds headers from properties', async () => {
  const msg = buildMsg({ props: { '0037': 'Draft note', '0C1A': 'Asha', '0C1F': 'asha@corp.example.test', '1000': 'SYNTHETIC draft body.' } });
  const parsed = await parseMsgWithHashes(msg);
  assert.equal(parsed.ok, true, parsed.error);
  assert.equal(parsed.from, '"Asha" <asha@corp.example.test>');
  assert.equal(parsed.subject, 'Draft note');
  assert.match(parsed.bodyText, /SYNTHETIC draft body/);
  assert.deepEqual(parsed.headerChecks.received.hops, []);
});

test('Outlook .msg input is bounded and type-checked', async () => {
  assert.equal((await parseMsgWithHashes(new ArrayBuffer(0))).ok, false);
  assert.match((await parseMsgWithHashes(new ArrayBuffer(MAX_MSG_BYTES + 1))).error, /10 MB/);
  assert.match((await parseMsgWithHashes(new TextEncoder().encode('From: a@b.test\r\n\r\nhi').buffer)).error, /not an Outlook/);
});
