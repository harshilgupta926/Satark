// Fields, payloads and confirmation phrases for FIRSTLIGHT native response actions.
// The confirmation text must match firstlight_endpoint_policy.confirmation_phrase and
// integrations/native_response.py exactly; tests/response-actions.test.mjs pins both.

export const RESPONSE_ACTIONS = {
  'native.block_ip': {
    label: 'Block an IP address for 5 minutes',
    fields: [{ key: 'ip_address', label: 'Public IP address', placeholder: '203.0.113.10' }],
  },
  'native.kill_process': {
    label: 'Kill a process',
    fields: [
      { key: 'pid', label: 'Process ID (PID)', placeholder: '4242', numeric: true },
      { key: 'start_ticks', label: 'Process start time (start_ticks from the process event)', placeholder: '987654', numeric: true },
      { key: 'process_name', label: 'Process name', placeholder: 'xmrig' },
    ],
  },
  'native.quarantine_file': {
    label: 'Quarantine a file',
    fields: [
      { key: 'path', label: 'Full file path', placeholder: '/home/user/Downloads/invoice.sh' },
      { key: 'sha256', label: 'File SHA-256', placeholder: '64 hexadecimal characters' },
    ],
  },
  'native.stop_service': {
    label: 'Stop a service',
    fields: [{ key: 'unit', label: 'Service unit', placeholder: 'suspicious.service' }],
  },
};

export function actionLabel(action) {
  return RESPONSE_ACTIONS[action]?.label ?? action;
}

/** Build the approval payload; returns { payload } or { error } with a readable reason. */
export function buildPayload(action, sensorId, values) {
  const spec = RESPONSE_ACTIONS[action];
  if (!spec) return { error: 'This response action is not supported.' };
  const payload = { sensor_id: sensorId.trim() };
  for (const field of spec.fields) {
    const raw = String(values[field.key] ?? '').trim();
    if (!raw) return { error: `Enter the ${field.label.toLowerCase()}.` };
    if (field.numeric) {
      if (!/^\d{1,19}$/.test(raw)) return { error: `${field.label} must be a whole number.` };
      const number = Number(raw);
      if (!Number.isSafeInteger(number)) return { error: `${field.label} is too large.` };
      payload[field.key] = number;
    } else {
      payload[field.key] = field.key === 'sha256' ? raw.toLowerCase() : raw;
    }
  }
  return { payload };
}

/** The exact text the executor must type before the approved action is queued. */
export function confirmationFor(action, sensorId, payload) {
  switch (action) {
    case 'native.block_ip': return `CONFIRM BLOCK_IP ${sensorId} ${payload.ip_address ?? ''}`;
    case 'native.kill_process': return `CONFIRM KILL_PROCESS ${sensorId} ${payload.pid}:${payload.start_ticks}`;
    case 'native.quarantine_file': return `CONFIRM QUARANTINE_FILE ${sensorId} ${String(payload.sha256 ?? '').slice(0, 16)}`;
    case 'native.stop_service': return `CONFIRM STOP_SERVICE ${sensorId} ${payload.unit}`;
    default: return '';
  }
}

/** One-line description of an approval's target for the list. */
export function describeTarget(action, payload) {
  switch (action) {
    case 'native.block_ip': return String(payload.ip_address ?? '');
    case 'native.kill_process': return `${payload.process_name} (PID ${payload.pid})`;
    case 'native.quarantine_file': return String(payload.path ?? '');
    case 'native.stop_service': return String(payload.unit ?? '');
    default: return '';
  }
}
