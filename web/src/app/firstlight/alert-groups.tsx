'use client';

export type FindingGroup = {
  group_id: string;
  rule_id: string;
  title: string;
  entity_type: 'endpoint' | 'account' | 'source_ip' | 'unattributed';
  entity_value: string;
  finding_ids: string[];
  finding_count: number;
  evidence_ids: string[];
  first_seen: string | null;
  last_seen: string | null;
  severity: string;
  confidence: string;
  timeline: { finding_id: string; first_seen: string | null; last_seen: string | null; evidence_ids: string[] }[];
  explanation: string;
};

const ENTITY_LABEL: Record<FindingGroup['entity_type'], string> = {
  endpoint: 'Endpoint',
  account: 'Account',
  source_ip: 'Source',
  unattributed: 'No recorded endpoint, account or source',
};

export const severityChip = (severity: string) => (severity === 'high' || severity === 'critical' ? 'risk-chip' : 'review-chip');

function when(value: string | null) {
  if (!value) return 'no valid source time';
  // The engine reads a time without a zone as UTC; the browser would read it as local time.
  const zoned = /(Z|[+-]\d{2}:?\d{2})$/i.test(value) || !value.includes('T') ? value : value + 'Z';
  const parsed = Date.parse(zoned);
  return Number.isFinite(parsed) ? new Date(parsed).toLocaleString('en-IN') : value;
}

/** One entry per rule-and-entity burst, so repeated matches read as a single lead with its own timeline. */
export default function AlertGroups({ groups }: { groups: FindingGroup[] }) {
  if (!Array.isArray(groups) || groups.length === 0) return null;
  const grouped = groups.reduce((sum, group) => sum + group.finding_count, 0);
  return (
    <section className="fl-alert-groups" aria-labelledby="fl-alert-groups-title">
      <h3 id="fl-alert-groups-title">Alert groups ({groups.length})</h3>
      <p className="fl-readiness-note">
        {grouped} finding{grouped === 1 ? '' : 's'} grouped by rule and endpoint, account or source, with at most 60 minutes
        between consecutive findings. Every finding is still listed below; a group is a triage aid, not proof of one incident.
      </p>
      {groups.map((group, index) => (
        <article className="finding-card" key={group.group_id}>
          <div className="finding-number">{String(index + 1).padStart(2, '0')}</div>
          <div>
            <div className="finding-title-row">
              <h3>{group.title}</h3>
              <span className={severityChip(group.severity)}>{group.severity}</span>
            </div>
            <p>
              <strong>{group.finding_count} finding{group.finding_count === 1 ? '' : 's'}</strong>
              {' · '}{ENTITY_LABEL[group.entity_type] ?? 'Entity'}
              {group.entity_value ? <> <code>{group.entity_value}</code></> : null}
              {' · '}{when(group.first_seen)}{group.last_seen && group.last_seen !== group.first_seen ? ' → ' + when(group.last_seen) : ''}
            </p>
            <p>{group.explanation}</p>
            <details>
              <summary>Timeline</summary>
              <ol className="reference-list">
                {group.timeline.map(item => (
                  <li key={item.finding_id}>
                    {when(item.first_seen)} · {item.finding_id} · evidence {item.evidence_ids.join(', ') || 'none'}
                  </li>
                ))}
              </ol>
            </details>
            <small>Group {group.group_id} · Rule {group.rule_id} · Confidence: {group.confidence} · {group.evidence_ids.length} evidence reference{group.evidence_ids.length === 1 ? '' : 's'}</small>
          </div>
        </article>
      ))}
    </section>
  );
}
