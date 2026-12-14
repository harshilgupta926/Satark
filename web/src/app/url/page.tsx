'use client';

import { useState } from 'react';
import SiteHeader from '../site-header';
import { inspectUrl } from '../../lib/url-inspection.mjs';

type UrlResult = {
  ok: true;
  normalized: string;
  hostname: string;
  protocol: string;
  path: string;
  queryParameterNames: string[];
  hasFragment: boolean;
  findings: Array<{ severity: string; title: string; detail: string }>;
  summary: string;
  notice: string;
} | { ok: false; error: string };

type ModelFinding = { severity: string; title: string; detail: string };

export default function UrlReviewPage() {
  const [input, setInput] = useState('');
  const [result, setResult] = useState<UrlResult | null>(null);
  const [models, setModels] = useState<ModelFinding[] | null>(null);

  async function inspect() {
    const inspected = inspectUrl(input) as UrlResult;
    setResult(inspected);
    setModels(null);
    if (!inspected.ok || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(inspected.hostname)) return;
    // The trained link models are loaded only when a link is inspected, so the page itself stays light.
    const { scoreUrl, scoreHost, VERY_HIGH_WHOLE_LINK } = await import('../../lib/learned-models.mjs');
    const whole = scoreUrl(inspected.normalized) ?? scoreHost(inspected.hostname);
    const host = scoreHost(inspected.hostname);
    const found: ModelFinding[] = [];
    if (whole?.model === 'popular_domain') {
      found.push({ severity: 'info', title: 'Popular site', detail: 'This is one of the most visited sites, so the link models do not score it. Lookalikes of it are caught by the impersonation check.' });
    } else if (whole && whole.band !== 'low') {
      const both = whole.model === 'url_full' && whole.band === 'high' && host?.band === 'high';
      const cutoff = (VERY_HIGH_WHOLE_LINK as Record<string, number>)[whole.version];
      const veryHigh = !both && whole.model === 'url_full' && cutoff !== undefined && whole.score >= cutoff;
      found.push({ severity: whole.band === 'high' ? (both || veryHigh ? 'high' : 'medium') : 'low',
        title: whole.band === 'high' ? 'Link looks like known phishing links' : 'Link partly resembles phishing links',
        detail: 'A model trained on public phishing lists scored the link text. It does not open the page and can be wrong either way.' });
      if (both) found.push({ severity: 'high', title: 'Its web address also matches known phishing sites',
        detail: 'A second model that looks only at the web address agrees with the first. Together they are a strong sign; still check the site through the official app or by typing its address.' });
      if (veryHigh) found.push({ severity: 'high', title: 'Link is very close to known phishing links',
        detail: 'The link model scored this address far above its usual warning level, which genuine links almost never reach. Check the site through the official app or by typing its address.' });
    }
    setModels(found);
  }

  return (
    <main className="shell">
      <SiteHeader />
      <div className="container subpage" id="main-content" tabIndex={-1}>
        <div className="eyebrow">URL inspection</div>
        <h1>Inspect the link. Don’t visit it.</h1>
        <p className="lead">Paste a link to see where it really goes. It is never opened.</p>
        <section className="form-panel" aria-labelledby="url-inspect-heading">
          <h2 id="url-inspect-heading">URL structure review</h2>
          <p className="field-note">Links without http:// or https:// are read as HTTPS.</p>
          <label className="field-label" htmlFor="url-input">URL or hostname</label>
          <textarea id="url-input" value={input} onChange={event => { setInput(event.target.value); setResult(null); setModels(null); }}
            onKeyDown={event => { if (event.key === 'Enter' && !event.shiftKey && !event.nativeEvent.isComposing && input.trim()) { event.preventDefault(); void inspect(); } }}
            maxLength={4096} rows={3} placeholder="https://example.com/account/verify" />
          <div className="actions">
            <button className="btn btn-primary" type="button" disabled={!input.trim()} onClick={() => void inspect()}>Inspect URL locally</button>
            <button className="btn btn-secondary" type="button" disabled={!input} onClick={() => { setInput(''); setResult(null); setModels(null); }}>Clear</button>
          </div>
          {result && !result.ok && <p className="error-message" role="alert">{result.error}</p>}
          {result?.ok && (
            <section className="notice-panel" aria-labelledby="url-result-heading" aria-live="polite">
              <div className="eyebrow">Observations · not a verdict</div>
              <h3 id="url-result-heading">{result.summary}</h3>
              <dl className="detail-list">
                <div><dt>Hostname</dt><dd>{result.hostname}</dd></div>
                <div><dt>Scheme</dt><dd>{result.protocol}</dd></div>
                <div><dt>Path</dt><dd>{result.path}</dd></div>
                <div><dt>Query keys</dt><dd>{result.queryParameterNames.length ? result.queryParameterNames.join(', ') : 'None'}</dd></div>
                <div><dt>Fragment present</dt><dd>{result.hasFragment ? 'Yes' : 'No'}</dd></div>
              </dl>
              <p><strong>Normalized display:</strong> <code>{result.normalized}</code></p>
              {result.findings.length ? (
                <ul className="result-list">
                  {result.findings.map((finding, index) => <li key={finding.title + index}>
                    <strong>{finding.title}</strong> <span className="pill">{finding.severity.toUpperCase()}</span>
                    <p>{finding.detail}</p>
                  </li>)}
                </ul>
              ) : <p>No configured format-based cues were found.</p>}
              {models && (models.length ? (
                <>
                  <h4 className="model-findings-heading">Link models</h4>
                  <ul className="result-list">
                    {models.map((finding, index) => <li key={finding.title + index}>
                      <strong>{finding.title}</strong> <span className="pill">{finding.severity.toUpperCase()}</span>
                      <p>{finding.detail}</p>
                    </li>)}
                  </ul>
                </>
              ) : <p>The link models did not flag this address.</p>)}
              <p className="muted">{result.notice}</p>
            </section>
          )}
        </section>
      </div>
    </main>
  );
}
