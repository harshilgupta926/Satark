'use client';

import { useEffect, useState } from 'react';

type Health = {
  status: 'configuration-only';
  checks: {
    analysis: { mode: string; configured: boolean };
    localModel: { configured: boolean };
    rateLimit: { mode: string; configured: boolean; sharedAcrossInstances: boolean };
    persistentStorage: { configured: boolean; clientConfigured: boolean; serverClientMatch: boolean };
  };
  note?: string;
};

export default function ServiceReadiness() {
  const [health, setHealth] = useState<Health | null>(null);
  const [unavailable, setUnavailable] = useState(false);

  useEffect(() => {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 4500);
    fetch('/api/health', { cache: 'no-store', signal: controller.signal })
      .then(async response => {
        if (!response.ok) throw new Error('Health endpoint unavailable');
        const value: unknown = await response.json();
        if (!value || typeof value !== 'object' || !('checks' in value) || !('status' in value) || value.status !== 'configuration-only') {
          throw new Error('Unexpected health response');
        }
        return value as Health;
      })
      .then(value => { setHealth(value); setUnavailable(false); })
      .catch(() => setUnavailable(true))
      .finally(() => clearTimeout(timeout));
    return () => { clearTimeout(timeout); controller.abort(); };
  }, []);

  if (unavailable) {
    return <div className="readiness-banner readiness-degraded" role="status">
      <span className="readiness-dot" aria-hidden="true" />
      <div className="readiness-body">
        <strong>Status unavailable</strong>
        <small>We could not confirm this site’s status. Checks may still work; refresh the page to try again.</small>
      </div>
    </div>;
  }
  if (!health) return <div className="readiness-banner" role="status" aria-live="polite">
    <span className="readiness-dot" aria-hidden="true" />
    <div className="readiness-body"><strong>Checking status…</strong></div>
  </div>;

  // Browser-only mode is a supported setup, not a fault. Only server settings that
  // disagree, or a request-limit setting being ignored, need an administrator.
  const browserOnly = !health.checks.persistentStorage.configured;
  const needsAttention = health.checks.rateLimit.mode === 'misconfigured' ||
    (!browserOnly && health.checks.persistentStorage.clientConfigured && health.checks.persistentStorage.serverClientMatch !== true);
  const chips: Array<[string, string]> = [
    ['Checks', health.checks.analysis.configured ? 'built-in rules' : 'unavailable'],
    ['Your data', browserOnly ? 'this browser' : 'your SATARK server'],
  ];
  if (health.checks.localModel.configured) chips.push(['AI assistant', 'your own model']);

  return <div className={'readiness-banner ' + (needsAttention ? 'readiness-degraded' : '')} role="status">
    <span className="readiness-dot" aria-hidden="true" />
    <div className="readiness-body">
      <strong>{needsAttention ? 'Some settings need an administrator' : browserOnly ? 'Everything runs on this device' : 'Connected to your SATARK server'}</strong>
      <div className="readiness-chips">{chips.map(([label, value]) => <span key={label}>{label}: <b>{value}</b></span>)}</div>
      <details className="readiness-details">
        <summary>How this works</summary>
        <p>
          Checks use SATARK’s built-in rules; no outside AI service is needed.
          {health.checks.localModel.configured && ' This site can also ask its own private AI model for a second opinion; nothing goes to a third party.'}
          {browserOnly
            ? ' Your cases and evidence stay in this browser and are never uploaded.'
            : ' Your cases and evidence are saved on your SATARK server and shared only with your workspace.'}
        </p>
      </details>
    </div>
  </div>;
}
