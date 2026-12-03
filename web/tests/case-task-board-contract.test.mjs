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

test('case task board exposes versioned playbooks with safe partial-failure handling', async () => {
  const source = await readFile(componentUrl, 'utf8');
  const templates = await readFile(new URL('../src/lib/investigation-templates.mjs', import.meta.url), 'utf8');
  assert.match(source, /Start from an investigation playbook/);
  assert.match(source, /getInvestigationTemplate\(templateId\)/);
  assert.match(source, /Add ' \+ template\.tasks\.length \+ ' playbook tasks/);
  assert.match(source, /Refresh the task list before retrying to avoid duplicates/);
  assert.match(source, /Tasks are assigned manually and do not run actions/);
  assert.match(templates, /phishing-triage/);
  assert.match(templates, /malware-file/);
  assert.match(templates, /endpoint-activity/);
  assert.match(templates, /credential-compromise/);
  assert.match(templates, /network-activity/);
  assert.match(templates, /human review tasks only/);
});
