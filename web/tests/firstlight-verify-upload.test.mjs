import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

const panel = readFileSync(new URL('../src/app/firstlight/persistent-case-panel.tsx', import.meta.url), 'utf8');

test('verifying an uploaded original sends the workspace id the API requires', () => {
  const start = panel.indexOf('async function verifyOriginal');
  const body = panel.slice(start, panel.indexOf('return <section', start));
  assert.match(body, /\/verify\?' \+ new URLSearchParams\(\{ tenant_id: tenant\.id \}\)/);
  assert.match(body, /result\.detail/, 'FastAPI validation detail must reach the user instead of a generic message');
});

test('upload confirmation reads the digest from the evidence object the API returns', () => {
  assert.match(panel, /result\.evidence\.source_sha256/);
  assert.doesNotMatch(panel, /result\.integrity\.source_sha256/);
});

test('browser-only evidence feedback does not claim server storage or verification', () => {
  const uploadStart = panel.indexOf('async function uploadOriginal');
  const auditStart = panel.indexOf('async function verifyAuditChain', uploadStart);
  const upload = panel.slice(uploadStart, auditStart);
  assert.match(upload, /setMessage\(localMode\.active\s*\?\s*'Original evidence saved in this browser only\. SHA-256: '/);
  assert.match(upload, /:\s*'Private file uploaded\. Server SHA-256: '/);

  const downloadStart = panel.indexOf('async function downloadOriginal');
  const verifyStart = panel.indexOf('async function verifyOriginal', downloadStart);
  const download = panel.slice(downloadStart, verifyStart);
  assert.match(download, /localMode\.active\s*\?\s*' after this browser verified its stored SHA-256 digest\.'/);
  assert.match(download, /:\s*' after the server verified its stored SHA-256 digest\.'/);
});

test('browser-only acceptance journey expects the local evidence message', () => {
  const journey = readFileSync(new URL('./local-journey.mjs', import.meta.url), 'utf8');
  assert.match(journey, /getByText\(\/Original evidence saved in this browser only\\\. SHA-256:/);
  assert.doesNotMatch(journey, /getByText\(\/Private file uploaded/);
  assert.match(journey, /browser\.newContext\(\{\s*viewport:/);
  assert.match(journey, /const reportsPage = await context\.newPage\(\)/);
  assert.doesNotMatch(journey, /page\.context\(\)\.newPage\(\)/);
});

test('audit-chain message uses the fields the API actually returns', () => {
  assert.match(panel, /result\.events_checked/);
  assert.match(panel, /result\.failed_event_id/);
  assert.doesNotMatch(panel, /result\.event_count|result\.first_invalid_event_id/);
});
