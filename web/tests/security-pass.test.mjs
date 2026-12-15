import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  createMemoryStore, exportWorkspace, handleLocalRequest, importWorkspace, safeFilename, sha256Hex, canonicalJson,
} from '../src/lib/local-workspace.mjs';
import { parseLog, summaryText } from '../src/lib/session-log.mjs';

const call = (store, method, path, { query = {}, body, form } = {}) =>
  handleLocalRequest(store, { method, path, query: new URLSearchParams(query), body, form });

async function boot() {
  const store = createMemoryStore();
  const ws = (await call(store, 'GET', '/api/workspaces')).json.workspaces[0];
  const made = await call(store, 'POST', '/api/cases', { body: { tenant_id: ws.id, title: 'c' } });
  return { store, tenant: ws.id, caseId: made.json.case.id };
}

test('case creation bounds metadata like case update does', async () => {
  const { store, tenant } = await boot();
  const big = await call(store, 'POST', '/api/cases', { body: { tenant_id: tenant, title: 'x', metadata: { blob: 'a'.repeat(20000) } } });
  assert.equal(big.status, 400);
  const arr = await call(store, 'POST', '/api/cases', { body: { tenant_id: tenant, title: 'x', metadata: [1] } });
  assert.equal(arr.status, 400);
});

test('internal errors never echo exception text to the caller', async () => {
  const { store, tenant } = await boot();
  const broken = { ...store, save: async () => { throw new Error('secret-internal-detail'); } };
  const res = await call(broken, 'POST', '/api/cases', { body: { tenant_id: tenant, title: 'y' } });
  assert.equal(res.status, 500);
  assert.doesNotMatch(JSON.stringify(res.json), /secret-internal-detail/);
});

test('uploaded file names are reduced to a safe plain name', () => {
  assert.equal(safeFilename('..\\..\\etc/passwd'), 'passwd');
  assert.equal(safeFilename('a"b\r\nSet-Cookie: x.txt'), 'a_b__Set-Cookie_ x.txt');
  assert.equal(safeFilename(''), 'evidence.bin');
});

test('rows from another workspace cannot be read by id', async () => {
  const { store, tenant, caseId } = await boot();
  const form = new FormData();
  form.set('tenant_id', tenant); form.set('case_id', caseId); form.set('observed_at', new Date().toISOString());
  form.set('file', new File([new Uint8Array([1, 2, 3])], 'a.bin'));
  const id = (await call(store, 'POST', '/api/evidence', { form })).json.evidence.id;
  const state = await store.load();
  state.evidence[0].tenant_id = 'other-tenant';
  await store.save(state);
  assert.equal((await call(store, 'GET', `/api/evidence/${id}/verify`, { query: { tenant_id: tenant } })).status, 404);
  assert.equal((await call(store, 'GET', `/api/evidence/${id}/download`, { query: { tenant_id: tenant } })).status, 404);
});

test('a backup carrying another workspace\'s rows is rejected, even if re-sealed', async () => {
  const { store } = await boot();
  const backup = JSON.parse(JSON.stringify(await exportWorkspace(store)));
  backup.state.cases[0].tenant_id = 'someone-else';
  const { export_sha256, ...body } = backup;
  backup.export_sha256 = await sha256Hex(canonicalJson(body));
  await assert.rejects(importWorkspace(createMemoryStore(), backup), /another workspace/);
});

test('classroom summary cannot be forged through a stored category with line breaks', () => {
  const stored = JSON.stringify([{ at: new Date().toISOString(), score: 10, category: 'Scam\n\nHigh-priority results: 999\u2028x' }]);
  const entries = parseLog(stored);
  assert.equal(entries.length, 1);
  assert.doesNotMatch(entries[0].category, /[\n\r\u2028]/);
  assert.equal(summaryText(entries).split('\n').filter(l => l.startsWith('High-priority results')).length, 1);
});

test('exported report HTML escapes every interpolated value', () => {
  const src = readFileSync(new URL('../src/app/reports/persistent-reports.tsx', import.meta.url), 'utf8');
  const line = src.split('\n').find(l => l.includes('<!doctype html>'));
  assert.ok(line, 'html export template present');
  assert.ok(line.includes('<section><h2>${esc(s.heading)}</h2><pre>${esc(s.body)}</pre></section>'), 'section template escapes heading and body');
  const start = line.indexOf('${allSections.map(');
  const end = line.indexOf("join('\\n')}", start);
  assert.ok(start > 0 && end > start);
  const rest = line.slice(0, start) + line.slice(end + "join('\\n')}".length);
  for (const m of rest.matchAll(/\$\{([^}]*)\}/g)) {
    assert.ok(/^esc\(/.test(m[1].trim()) || m[1].trim() === 'item.report_version', 'unescaped interpolation: ' + m[1]);
  }
});

test('auth one-time-token pages spend the token once and strip it from the URL', () => {
  for (const page of ['verify-email', 'reset-password', 'accept-invitation']) {
    const src = readFileSync(new URL(`../src/app/${page}/page.tsx`, import.meta.url), 'utf8');
    assert.match(src, /started\.current/, page + ' guards against a double effect');
    assert.match(src, /history\.replaceState/, page + ' strips the token from the URL');
  }
});
