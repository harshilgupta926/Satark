import assert from 'node:assert/strict';
import test from 'node:test';
import { snapshotSections } from '../src/lib/report-snapshot-sections.mjs';

test('case report sections include evidence, original file digest, findings, and limitations', () => {
  const sections = snapshotSections({
    case_id: 'case-1', generated_at: '2026-12-03T00:00:00Z', source_file: 'events.json',
    evidence: [{ id: 'event-1', source: 'auth.log', kind: 'login', summary: 'Unexpected login', browser_digest: 'abc123' }],
    original_files: [{ filename: 'evidence.json', size_bytes: 12, content_type: 'application/json', sha256: 'def456' }],
    findings: [{ severity: 'high', title: 'Review login', refs: ['event-1'] }],
    limitations: ['Human review required'],
  });
  assert.deepEqual(sections.map(section => section.heading), ['Case overview', 'Findings', 'Evidence ledger', 'Original files', 'Method and limitations']);
  assert.match(sections.find(section => section.heading === 'Original files').body, /evidence\.json[\s\S]*def456/);
  assert.match(sections.find(section => section.heading === 'Evidence ledger').body, /Unexpected login[\s\S]*abc123/);
  assert.match(sections.find(section => section.heading === 'Findings').body, /Review login[\s\S]*event-1/);
});

test('empty and legacy snapshots still export useful case context', () => {
  assert.match(snapshotSections({})[0].body, /\{\}/);
  assert.match(snapshotSections('legacy report')[0].body, /legacy report/);
});
