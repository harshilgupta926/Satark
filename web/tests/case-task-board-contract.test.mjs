import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const componentUrl = new URL('../src/app/firstlight/case-task-board.tsx', import.meta.url);

test('case task board uses authenticated tenant-scoped API and bounded workflow states', async () => {
  const source = await readFile(componentUrl, 'utf8');
  assert.match(source, /authenticatedFetch\('\/api\/tasks\?' \+ query\)/);
  assert.match(source, /method: 'POST'/);
  assert.match(source, /method: 'PATCH'/);
  assert.match(source, /'owner', 'responder', 'analyst'/);
  assert.match(source, /'open', 'in_progress', 'blocked', 'done', 'cancelled'/);
  assert.match(source, /localOnly/);
  assert.match(source, /due_at: new Date\(dueAt\)\.toISOString\(\)/);
});

test('task board does not expose a delete or arbitrary command action', async () => {
  const source = await readFile(componentUrl, 'utf8');
  assert.doesNotMatch(source, /method: 'DELETE'/);
  assert.doesNotMatch(source, /shell|exec_command|arbitrary command/i);
});
