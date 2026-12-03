'use client';

import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { authenticatedFetch } from '../../lib/satark-auth';
import { getInvestigationTemplate, INVESTIGATION_TEMPLATES } from '../../lib/investigation-templates.mjs';

type Member = { user_id: string; email?: string; role: string };
type Task = {
  id: string;
  tenant_id: string;
  case_id: string;
  title: string;
  description: string;
  status: 'open' | 'in_progress' | 'blocked' | 'done' | 'cancelled';
  priority: 'low' | 'normal' | 'high' | 'urgent';
  assigned_to: string | null;
  due_at: string | null;
  created_by: string;
  updated_by: string;
  created_at: string;
  updated_at: string;
};

const statuses: Task['status'][] = ['open', 'in_progress', 'blocked', 'done', 'cancelled'];
const priorities: Task['priority'][] = ['low', 'normal', 'high', 'urgent'];
type PlaybookTask = { title: string; description: string; priority: Task['priority'] };
type InvestigationTemplate = { id: string; title: string; description: string; evidenceToCollect: string[]; tasks: PlaybookTask[] };
const investigationTemplates = INVESTIGATION_TEMPLATES as InvestigationTemplate[];

export default function CaseTaskBoard({
  tenantId, caseId, role, members, localOnly,
}: {
  tenantId: string;
  caseId: string;
  role: string;
  members: Member[];
  localOnly: boolean;
}) {
  const [tasks, setTasks] = useState<Task[]>([]);
  const [title, setTitle] = useState('');
  const [description, setDescription] = useState('');
  const [priority, setPriority] = useState<Task['priority']>('normal');
  const [assignee, setAssignee] = useState('');
  const [dueAt, setDueAt] = useState('');
  const [templateId, setTemplateId] = useState(INVESTIGATION_TEMPLATES[0].id);
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const canCreate = ['owner', 'responder', 'analyst'].includes(role.toLowerCase());
  const canAssign = ['owner', 'responder'].includes(role.toLowerCase());

  const load = useCallback(async () => {
    if (localOnly) return;
    setLoading(true);
    setError('');
    try {
      const query = new URLSearchParams({ tenant_id: tenantId, case_id: caseId });
      const response = await authenticatedFetch('/api/tasks?' + query);
      const payload = await response.json().catch(() => ({}));
      if (!response.ok || !Array.isArray(payload.tasks)) {
        throw new Error(typeof payload.detail === 'string' ? payload.detail : 'Case tasks could not be loaded.');
      }
      setTasks(payload.tasks as Task[]);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Case tasks could not be loaded.');
    } finally {
      setLoading(false);
    }
  }, [tenantId, caseId, localOnly]);

  useEffect(() => { void load(); }, [load]);

  async function createTask(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canCreate || !title.trim() || busy) return;
    setBusy(true); setError(''); setNotice('');
    try {
      const response = await authenticatedFetch('/api/tasks', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          tenant_id: tenantId,
          case_id: caseId,
          title: title.trim(),
          description: description.trim(),
          priority,
          ...(canAssign && assignee ? { assigned_to: assignee } : {}),
          ...(dueAt ? { due_at: new Date(dueAt).toISOString() } : {}),
        }),
      });
      const payload = await response.json().catch(() => ({}));
      if (!response.ok || !payload.task) {
        throw new Error(typeof payload.detail === 'string' ? payload.detail : 'Task could not be created.');
      }
      setTasks(previous => [payload.task as Task, ...previous]);
      setTitle(''); setDescription(''); setPriority('normal'); setAssignee(''); setDueAt('');
      setNotice('Task added to this case and recorded in the workspace audit trail.');
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Task could not be created.');
    } finally {
      setBusy(false);
    }
  }

  async function updateTask(task: Task, patch: Partial<Pick<Task, 'status' | 'priority'>>) {
    if (busy) return;
    setBusy(true); setError(''); setNotice('');
    try {
      const response = await authenticatedFetch('/api/tasks', {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ tenant_id: tenantId, case_id: caseId, task_id: task.id, ...patch }),
      });
      const payload = await response.json().catch(() => ({}));
      if (!response.ok || !payload.task) {
        throw new Error(typeof payload.detail === 'string' ? payload.detail : 'Task could not be updated.');
      }
      setTasks(previous => previous.map(item => item.id === task.id ? payload.task as Task : item));
      setNotice('Task updated and audit event recorded.');
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Task could not be updated.');
    } finally {
      setBusy(false);
    }
  }

  async function createTemplateTasks() {
    const template = getInvestigationTemplate(templateId) as InvestigationTemplate | null;
    if (!template || !canCreate || busy) return;
    const existingTitles = new Set(tasks.map(task => task.title.trim().toLocaleLowerCase()));
    const pending = template.tasks.filter(task => !existingTitles.has(task.title.toLocaleLowerCase()));
    if (!pending.length) {
      setNotice('All tasks from this playbook already exist in this case.');
      setError('');
      return;
    }
    setBusy(true); setError(''); setNotice('');
    const created: Task[] = [];
    try {
      for (const task of pending) {
        const response = await authenticatedFetch('/api/tasks', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            tenant_id: tenantId,
            case_id: caseId,
            title: task.title,
            description: task.description,
            priority: task.priority,
          }),
        });
        const payload = await response.json().catch(() => ({}));
        if (!response.ok || !payload.task) {
          throw new Error(typeof payload.detail === 'string' ? payload.detail : 'A playbook task could not be created.');
        }
        created.push(payload.task as Task);
      }
      setTasks(previous => [...created, ...previous]);
      setNotice('Added ' + created.length + ' review tasks from “' + template.title + '”. Tasks are assigned manually and do not run actions.');
    } catch (e) {
      if (created.length) setTasks(previous => [...created, ...previous]);
      setError((e instanceof Error ? e.message : 'Playbook could not be completed.') +
        ' ' + created.length + ' of ' + pending.length +
        ' new tasks were confirmed. Refresh the task list before retrying to avoid duplicates.');
    } finally {
      setBusy(false);
    }
  }

  if (localOnly) {
    return <div className="private-upload"><strong>Investigation tasks</strong><p className="hint">The task board requires an authenticated self-hosted workspace. Browser-only mode keeps its case data local and does not create server tasks.</p></div>;
  }

  return <section className="private-upload" aria-labelledby="case-task-heading">
    <div className="panel-heading"><div><strong id="case-task-heading">Investigation tasks</strong><p className="hint">Tasks are tenant-scoped, case-bound and audit logged.</p></div><span className="safe-chip">{tasks.length} tasks</span></div>
    {error && <p className="error-message" role="alert">{error}</p>}
    {notice && <p className="success-message" role="status">{notice}</p>}
    {canCreate && <form onSubmit={createTask} className="case-task-form">
      <label className="field-label" htmlFor="case-task-title">Task title</label>
      <input id="case-task-title" required maxLength={240} value={title} onChange={event => setTitle(event.target.value)} placeholder="e.g. Verify endpoint timeline" disabled={busy} />
      <label className="field-label" htmlFor="case-task-description">Details</label>
      <textarea id="case-task-description" rows={2} maxLength={4000} value={description} onChange={event => setDescription(event.target.value)} placeholder="Describe the expected evidence or outcome." disabled={busy} />
      <div className="form-grid">
        <div><label className="field-label" htmlFor="case-task-priority">Priority</label><select id="case-task-priority" value={priority} onChange={event => setPriority(event.target.value as Task['priority'])} disabled={busy}>{priorities.map(value => <option key={value} value={value}>{value}</option>)}</select></div>
        <div><label className="field-label" htmlFor="case-task-due">Due date</label><input id="case-task-due" type="datetime-local" value={dueAt} onChange={event => setDueAt(event.target.value)} disabled={busy} /></div>
      </div>
      {canAssign && <div><label className="field-label" htmlFor="case-task-assignee">Assign to</label><select id="case-task-assignee" value={assignee} onChange={event => setAssignee(event.target.value)} disabled={busy}><option value="">Unassigned</option>{members.filter(member => ['owner', 'responder', 'analyst'].includes(member.role)).map(member => <option key={member.user_id} value={member.user_id}>{member.email || member.user_id.slice(0, 8)} · {member.role}</option>)}</select></div>}
      <button className="btn btn-secondary" type="submit" disabled={busy || !title.trim()}>{busy ? 'Saving…' : 'Add investigation task'}</button>
    </form>}
    <details className="case-task-template">
      <summary>Start from an investigation playbook</summary>
      <div className="form-grid">
        <div>
          <label className="field-label" htmlFor="case-task-template">Playbook</label>
          <select id="case-task-template" value={templateId} onChange={event => setTemplateId(event.target.value)} disabled={busy}>
            {investigationTemplates.map(template => <option key={template.id} value={template.id}>{template.title}</option>)}
          </select>
        </div>
      </div>
      {(() => {
        const template = getInvestigationTemplate(templateId) as InvestigationTemplate | null;
        if (!template) return null;
        return <>
          <p className="hint">{template.description}</p>
          <p className="hint"><strong>Evidence to collect:</strong> {template.evidenceToCollect.join(' · ')}</p>
          <ol className="case-task-template-list">{template.tasks.map(task =>
            <li key={task.title}><strong>{task.title}</strong><span>{task.description}</span></li>
          )}</ol>
          <button type="button" className="btn btn-secondary" onClick={() => void createTemplateTasks()} disabled={busy || !canCreate}>
            {busy ? 'Adding tasks…' : 'Add ' + template.tasks.length + ' playbook tasks'}
          </button>
        </>;
      })()}
      <p className="hint">Playbooks create human review tasks only. They do not collect telemetry, run commands, or execute response actions.</p>
    </details>
    {!canCreate && <p className="hint">Your workspace role can view tasks but cannot create or change them.</p>}
    {loading ? <p className="hint" role="status">Loading tasks…</p> : tasks.length ? <div className="case-notes-list">{tasks.map(task => {
      const overdue = task.due_at && Date.parse(task.due_at) < Date.now() && !['done', 'cancelled'].includes(task.status);
      const assigned = members.find(member => member.user_id === task.assigned_to);
      return <article className="case-note case-task" key={task.id}>
        <div className="panel-heading"><strong>{task.title}</strong><span className={overdue ? 'review-chip' : 'safe-chip'}>{overdue ? 'Overdue' : task.priority}</span></div>
        {task.description && <p>{task.description}</p>}
        <small>{assigned ? 'Assigned to ' + (assigned.email || assigned.user_id.slice(0, 8)) : 'Unassigned'}{task.due_at ? ' · Due ' + new Date(task.due_at).toLocaleString() : ''}</small>
        <div className="form-grid">
          <div><label className="field-label" htmlFor={'task-status-' + task.id}>Status</label><select id={'task-status-' + task.id} value={task.status} disabled={busy || !canCreate} onChange={event => void updateTask(task, { status: event.target.value as Task['status'] })}>{statuses.map(value => <option key={value} value={value}>{value.replace('_', ' ')}</option>)}</select></div>
          <div><label className="field-label" htmlFor={'task-priority-' + task.id}>Priority</label><select id={'task-priority-' + task.id} value={task.priority} disabled={busy || !canCreate} onChange={event => void updateTask(task, { priority: event.target.value as Task['priority'] })}>{priorities.map(value => <option key={value} value={value}>{value}</option>)}</select></div>
        </div>
      </article>;
    })}</div> : <p className="empty-state">No tasks yet. Add the first investigation task above.</p>}
    <button type="button" className="mini-btn" onClick={() => void load()} disabled={loading || busy}>Refresh tasks</button>
  </section>;
}
