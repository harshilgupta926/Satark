import test from 'node:test';
import assert from 'node:assert/strict';
import { filterCases } from '../src/lib/case-search.mjs';

const rows = [
  { id: 'case-1', title: 'Suspicious PowerShell', status: 'open', severity: 'high', assigned_to: 'analyst-a' },
  { id: 'case-2', title: 'Phishing email', status: 'contained', severity: 'medium', assigned_to: 'analyst-b' },
  { id: 'case-3', title: 'Endpoint persistence', status: 'resolved', severity: 'critical', assigned_to: null },
];

test('case search is case-insensitive and trims input', () => {
  assert.deepEqual(filterCases(rows, '  POWERSHELL  ').map(row => row.id), ['case-1']);
});

test('case search covers title, status, severity, assignee and case id', () => {
  assert.deepEqual(filterCases(rows, 'contained').map(row => row.id), ['case-2']);
  assert.deepEqual(filterCases(rows, 'CRITICAL').map(row => row.id), ['case-3']);
  assert.deepEqual(filterCases(rows, 'analyst-b').map(row => row.id), ['case-2']);
  assert.deepEqual(filterCases(rows, 'case-1').map(row => row.id), ['case-1']);
});

test('empty query returns a copy and does not mutate source order', () => {
  const result = filterCases(rows, '  ');
  assert.deepEqual(result, rows);
  assert.notEqual(result, rows);
  assert.deepEqual(rows.map(row => row.id), ['case-1', 'case-2', 'case-3']);
});

test('malformed collection is handled safely', () => {
  assert.deepEqual(filterCases(null, 'test'), []);
  assert.deepEqual(filterCases([null, {}, rows[0]], 'powershell').map(row => row.id), ['case-1']);
});
