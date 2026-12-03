/** Versioned, non-executing investigation playbooks for FIRSTLIGHT.
 *
 * Templates create human review tasks only. They do not fetch telemetry, change
 * case state, run commands, or execute endpoint response actions.
 */
export const INVESTIGATION_TEMPLATE_VERSION = '1.0.0';

function deepFreeze(value) {
  if (!value || typeof value !== 'object' || Object.isFrozen(value)) return value;
  Object.freeze(value);
  Object.values(value).forEach(deepFreeze);
  return value;
}

export const INVESTIGATION_TEMPLATES = deepFreeze([
  {
    id: 'phishing-triage',
    title: 'Phishing and suspicious message',
    description: 'Validate sender, destination, message context and any reported interaction.',
    evidenceToCollect: ['Original message or approved export', 'Mail gateway and authentication logs', 'Reported URLs and attachment hashes'],
    tasks: [
      { title: 'Preserve the original message', description: 'Collect the original message or approved export with source, received time and SHA-256. Do not forward or modify the source artifact.', priority: 'high' },
      { title: 'Verify sender and delivery path', description: 'Review sender identity, authentication results, reply-to, routing headers and delivery context.', priority: 'high' },
      { title: 'Review URLs and attachments safely', description: 'Record destinations and file hashes. Use approved isolated analysis; do not open or execute untrusted content.', priority: 'high' },
      { title: 'Check user interaction and scope', description: 'Confirm whether links were visited, credentials entered, or attachments opened; identify potentially affected accounts.', priority: 'normal' },
      { title: 'Document disposition and closure', description: 'Record corroborating evidence, unresolved questions, user impact and the reason for the final classification.', priority: 'normal' },
    ],
  },
  {
    id: 'malware-file',
    title: 'Suspicious file or malware report',
    description: 'Preserve file identity, establish provenance and corroborate static findings.',
    evidenceToCollect: ['Original file or protected acquisition', 'SHA-256 and file metadata', 'Endpoint and detection telemetry'],
    tasks: [
      { title: 'Preserve and hash the original file', description: 'Record acquisition source, original filename, size, timestamps and SHA-256. Keep the original unchanged.', priority: 'urgent' },
      { title: 'Validate file type and structure', description: 'Compare content signatures with the declared type and review parser/structure anomalies and unsupported formats.', priority: 'high' },
      { title: 'Review independent detection signals', description: 'Record exact rule IDs, versions, source provenance and limitations. A no-match result is not a safety clearance.', priority: 'high' },
      { title: 'Correlate endpoint activity', description: 'Review process, file, network and user events around the observed time; preserve source timestamps and host identity.', priority: 'high' },
      { title: 'Record containment decision and recovery', description: 'Document approval, target scope, rollback path and verification evidence. Do not execute response from this template.', priority: 'normal' },
    ],
  },
  {
    id: 'endpoint-activity',
    title: 'Endpoint security investigation',
    description: 'Build a time-bounded view of host, process, identity and network activity.',
    evidenceToCollect: ['Endpoint alerts and agent identity', 'Process and authentication events', 'Host inventory and approved baseline'],
    tasks: [
      { title: 'Confirm endpoint identity and time window', description: 'Record agent ID, hostname, owner, timezone, clock offset and investigation window.', priority: 'high' },
      { title: 'Preserve source alerts and telemetry', description: 'Capture original alert records, source IDs, collection time and integrity hashes.', priority: 'high' },
      { title: 'Reconstruct process ancestry', description: 'Correlate parent/child process events and execution context; distinguish observed facts from inferred relationships.', priority: 'high' },
      { title: 'Correlate identity and network events', description: 'Compare logons, sessions, connections and relevant DNS/proxy records on a normalized timeline.', priority: 'normal' },
      { title: 'Review impact and recovery evidence', description: 'Record affected assets, approved actions, validation results and any unresolved endpoint state.', priority: 'normal' },
    ],
  },
  {
    id: 'credential-compromise',
    title: 'Suspected credential compromise',
    description: 'Review authentication, session and account-control changes without assuming compromise.',
    evidenceToCollect: ['Identity-provider sign-in events', 'MFA and recovery-method audit events', 'Session and mailbox activity'],
    tasks: [
      { title: 'Preserve sign-in and identity audit events', description: 'Capture source-native event IDs, timestamps, IP/device context, authentication result and provider metadata.', priority: 'high' },
      { title: 'Review unfamiliar sign-ins and sessions', description: 'Correlate successful and failed sign-ins, session creation, token use and known travel/VPN context.', priority: 'high' },
      { title: 'Check MFA and recovery changes', description: 'Verify changes to MFA methods, recovery addresses, credentials and account permissions against approved activity.', priority: 'urgent' },
      { title: 'Review mailbox and application activity', description: 'Check forwarding rules, delegated access, OAuth grants and sensitive application access where available.', priority: 'high' },
      { title: 'Document account-owner validation', description: 'Record user confirmation, corroborating evidence, approved remediation and post-remediation verification.', priority: 'normal' },
    ],
  },
  {
    id: 'network-activity',
    title: 'Suspicious network activity',
    description: 'Validate destination context and correlate network events with endpoint evidence.',
    evidenceToCollect: ['Firewall, proxy or DNS source records', 'Destination and asset context', 'Related process and identity telemetry'],
    tasks: [
      { title: 'Preserve network source records', description: 'Capture original event IDs, source/destination, ports, protocol, timestamp, sensor and digest.', priority: 'high' },
      { title: 'Validate destination context', description: 'Check ownership, business purpose, reputation source and observation time; do not treat a single reputation label as proof.', priority: 'high' },
      { title: 'Correlate endpoint and identity events', description: 'Link activity to host, process, user and authentication records using explicit time bounds.', priority: 'high' },
      { title: 'Assess scope and recurrence', description: 'Identify other hosts, users, destinations and repeated events; note gaps in sensor coverage.', priority: 'normal' },
      { title: 'Record disposition and follow-up', description: 'Document evidence-backed conclusions, confidence limits, required monitoring and closure rationale.', priority: 'normal' },
    ],
  },
]);

export function getInvestigationTemplate(id) {
  const template = INVESTIGATION_TEMPLATES.find(item => item.id === id);
  return template ? {
    ...template,
    evidenceToCollect: [...template.evidenceToCollect],
    tasks: template.tasks.map(task => ({ ...task })),
  } : null;
}
