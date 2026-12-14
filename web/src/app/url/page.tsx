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

type SurveyFinding = { code: string; severity: string; title: string; detail: string };
type SurveyReport = {
  ok: true;
  opened: boolean;
  verdict: 'likely_phishing' | 'suspicious' | 'no_warning_signs';
  risk: 'high' | 'medium' | 'low';
  label: string;
  summary: string;
  error?: string;
  findings: SurveyFinding[];
  chain: Array<{ url: string; host: string; status: number }>;
  page: { opened: boolean; status: number | null; contentType: string | null; bytesRead: number; truncated: boolean; title: string; finalUrl: string; https: boolean | null;
    certificate: { subject: string; issuer: string; validFrom: string | null; validTo: string | null } | null };
  facts: { formTargets?: string[]; externalScriptHosts?: string[]; clientRedirects?: Array<{ kind: string; target: string }>; claimedBrands?: string[]; fileType?: string; fileVerdict?: string } | null;
  checked: string[];
  notChecked: string[];
  notice: string;
};
type SurveyState = { status: 'idle' } | { status: 'loading' } | { status: 'error'; message: string } | { status: 'done'; report: SurveyReport };

function SurveyResult({ report }: { report: SurveyReport }) {
  const { page } = report;
  return (
    <section className="notice-panel" data-risk={report.risk} aria-labelledby="survey-result-heading" aria-live="polite">
      <div className="eyebrow">Live link survey · {report.opened ? 'page opened by SATARK’s server' : 'page not opened'}</div>
      <h3 id="survey-result-heading">{report.label}</h3>
      <p>{report.summary}</p>
      {report.chain.length > 0 && (
        <>
          <h4 className="model-findings-heading">Where the link went</h4>
          <ol className="result-list">
            {report.chain.map((step, index) => <li key={step.url + index} data-severity="info">
              <code>{step.url}</code> <span className="pill">{step.status || '—'}</span>
            </li>)}
          </ol>
        </>
      )}
      {report.opened && (
        <dl className="detail-list">
          {page.finalUrl && <div><dt>Final address</dt><dd><code>{page.finalUrl}</code></dd></div>}
          {page.title && <div><dt>Page title</dt><dd>{page.title}</dd></div>}
          <div><dt>Content</dt><dd>{page.contentType} · {Math.max(1, Math.round(page.bytesRead / 1024))} KB read{page.truncated ? ' (cut at 2 MB)' : ''}</dd></div>
          <div><dt>Encryption</dt><dd>{page.https ? 'HTTPS, certificate verified' + (page.certificate?.issuer ? ' (issued by ' + page.certificate.issuer + ')' : '') : 'None (plain HTTP)'}</dd></div>
          {report.facts?.formTargets?.length ? <div><dt>Forms send to</dt><dd>{report.facts.formTargets.join(', ')}</dd></div> : null}
          {report.facts?.externalScriptHosts?.length ? <div><dt>Scripts from</dt><dd>{report.facts.externalScriptHosts.join(', ')}</dd></div> : null}
          {report.facts?.fileType ? <div><dt>File type</dt><dd>{report.facts.fileType} · {report.facts.fileVerdict}</dd></div> : null}
        </dl>
      )}
      {report.findings.length ? (
        <ul className="result-list">
          {report.findings.map((finding, index) => <li key={finding.code + finding.title + index} data-severity={finding.severity}>
            <strong>{finding.title}</strong> <span className="pill">{finding.severity.toUpperCase()}</span>
            <p>{finding.detail}</p>
          </li>)}
        </ul>
      ) : <p>No warning signs were found in what SATARK could check.</p>}
      <details>
        <summary>What was and wasn’t checked</summary>
        <h4 className="model-findings-heading">Checked</h4>
        <ul>{report.checked.map(item => <li key={item}>{item}</li>)}</ul>
        <h4 className="model-findings-heading">Not checked</h4>
        <ul>{report.notChecked.map(item => <li key={item}>{item}</li>)}</ul>
      </details>
      <p className="muted">{report.notice} A result without warnings is not a guarantee that a link is safe.</p>
    </section>
  );
}

export default function UrlReviewPage() {
  const [input, setInput] = useState('');
  const [result, setResult] = useState<UrlResult | null>(null);
  const [models, setModels] = useState<ModelFinding[] | null>(null);
  const [survey, setSurvey] = useState<SurveyState>({ status: 'idle' });

  function reset(value: string) {
    setInput(value); setResult(null); setModels(null); setSurvey({ status: 'idle' });
  }

  // Only runs when the user presses the button: SATARK's server visits the link, not this browser.
  async function openAndInspect() {
    const url = input.trim();
    if (!url) return;
    setSurvey({ status: 'loading' });
    try {
      const response = await fetch('/api/link-survey', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url }),
        cache: 'no-store',
        signal: AbortSignal.timeout(25_000),
      });
      const body: unknown = await response.json().catch(() => null);
      if (!response.ok || !body || typeof body !== 'object' || (body as { ok?: unknown }).ok !== true) {
        const message = body && typeof body === 'object' && typeof (body as { error?: unknown }).error === 'string'
          ? (body as { error: string }).error
          : response.status === 404 ? 'Opening links is not available on this deployment.' : 'The link could not be opened. Try again later.';
        setSurvey({ status: 'error', message });
        return;
      }
      setSurvey({ status: 'done', report: body as SurveyReport });
    } catch (error) {
      setSurvey({ status: 'error', message: error instanceof DOMException && error.name === 'TimeoutError'
        ? 'Opening the link took too long. SATARK stopped waiting.'
        : 'SATARK could not reach its server to open the link. Check your connection and retry.' });
    }
  }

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
        <p className="lead">Paste a link to see where it really goes. It is not opened unless you ask SATARK to open it.</p>
        <section className="form-panel" aria-labelledby="url-inspect-heading">
          <h2 id="url-inspect-heading">URL structure review</h2>
          <p className="field-note">Links without http:// or https:// are read as HTTPS.</p>
          <label className="field-label" htmlFor="url-input">URL or hostname</label>
          <textarea id="url-input" value={input} onChange={event => reset(event.target.value)}
            onKeyDown={event => { if (event.key === 'Enter' && !event.shiftKey && !event.nativeEvent.isComposing && input.trim()) { event.preventDefault(); void inspect(); } }}
            maxLength={4096} rows={3} placeholder="https://example.com/account/verify" />
          <div className="actions">
            <button className="btn btn-primary" type="button" disabled={!input.trim()} onClick={() => void inspect()}>Inspect URL locally</button>
            <button className="btn btn-secondary" type="button" disabled={!input} onClick={() => reset('')}>Clear</button>
          </div>
          <section className="notice-panel" aria-labelledby="link-survey-heading">
            <h3 id="link-survey-heading">Open and inspect the page</h3>
            <p>For a deeper check, SATARK’s server can visit the link for you and look at what it really leads to: every redirect, and the final page’s forms, fields, scripts, wording and brand names. <strong>Your browser does not open the link.</strong> SATARK does not run the page’s scripts, keep cookies, submit forms or download anything to your device, and it never connects to private or local network addresses. The site will see a visit from SATARK’s server.</p>
            <div className="actions">
              <button className="btn btn-primary" type="button" disabled={!input.trim() || survey.status === 'loading'} onClick={() => void openAndInspect()}>
                {survey.status === 'loading' ? 'Opening the link…' : 'Open and inspect the page'}
              </button>
            </div>
            {survey.status === 'loading' && <p className="field-note" role="status">SATARK’s server is visiting the link. This takes up to 10 seconds.</p>}
            {survey.status === 'error' && <p className="error-message" role="alert">{survey.message}</p>}
          </section>
          {survey.status === 'done' && <SurveyResult report={survey.report} />}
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
