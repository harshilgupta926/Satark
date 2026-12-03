import test from 'node:test';
import assert from 'node:assert/strict';
import {
  getInvestigationTemplate,
  INVESTIGATION_TEMPLATES,
  INVESTIGATION_TEMPLATE_VERSION,
} from '../src/lib/investigation-templates.mjs';

test('investigation playbooks are versioned, uniquely identified and actionable', () => {
  assert.equal(INVESTIGATION_TEMPLATE_VERSION, '1.0.0');
  assert.equal(INVESTIGATION_TEMPLATES.length, 5);
  const ids = INVESTIGATION_TEMPLATES.map(item => item.id);
  assert.equal(new Set(ids).size, ids.length);
  for (const template of INVESTIGATION_TEMPLATES) {
    assert.ok(template.title.length > 4);
    assert.ok(template.description.length > 20);
    assert.ok(template.evidenceToCollect.length >= 2);
    assert.ok(template.tasks.length >= 4);
    assert.ok(Object.isFrozen(template) && Object.isFrozen(template.tasks));
    const titles = template.tasks.map(task => task.title.toLowerCase());
    assert.equal(new Set(titles).size, titles.length, template.id + ' task titles must be unique');
    for (const task of template.tasks) {
      assert.ok(task.title.length > 4);
      assert.ok(task.description.length > 20);
      assert.ok(['low', 'normal', 'high', 'urgent'].includes(task.priority));
    }
  }
});

test('template lookup returns defensive copies and rejects unknown IDs', () => {
  const first = getInvestigationTemplate('phishing-triage');
  assert.ok(first);
  first.tasks[0].title = 'mutated';
  first.evidenceToCollect.push('mutated');
  const second = getInvestigationTemplate('phishing-triage');
  assert.notEqual(second.tasks[0].title, 'mutated');
  assert.ok(!second.evidenceToCollect.includes('mutated'));
  assert.equal(getInvestigationTemplate('not-a-template'), null);
});

test('playbooks are human review checklists, never executable response plans', () => {
  for (const template of INVESTIGATION_TEMPLATES) {
    const serialized = JSON.stringify(template).toLowerCase();
    assert.doesNotMatch(serialized, /powershell|shell_command|exec\(|spawn\(|curl\s|iptables|block_ip|isolate_host/);
    assert.ok(template.tasks.every(task => !('command' in task) && !('action' in task)));
  }
});
