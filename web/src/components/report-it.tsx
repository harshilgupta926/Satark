'use client';

import { useState } from 'react';
import { REPORT_LINKS } from '../lib/report-summary.mjs';

// "Report it" for Indian victims: copies a plain-text summary and links to the
// official reporting sites. Nothing is submitted or sent from here.
export default function ReportIt({ summary, idPrefix }: { summary: string; idPrefix: string }) {
  const [status, setStatus] = useState('');
  const [showText, setShowText] = useState(false);

  async function copy() {
    setStatus('');
    try {
      if (!navigator.clipboard?.writeText) throw new Error('unavailable');
      await navigator.clipboard.writeText(summary);
      setStatus('Copied. Paste it into your complaint.');
    } catch {
      setShowText(true);
      setStatus('Could not copy. Select the text below and copy it.');
    }
  }

  const headingId = idPrefix + '-report-title';
  return (
    <section className="notice-panel report-it" aria-labelledby={headingId}>
      <h3 id={headingId}>Report it</h3>
      <p>Lost money? Call <a href={'tel:' + REPORT_LINKS.helpline}><strong>1930</strong></a> now, the national cyber fraud helpline.</p>
      <div className="actions">
        <button type="button" className="btn btn-primary" onClick={() => { void copy(); }}>Copy report summary</button>
        <button type="button" className="btn btn-secondary" aria-expanded={showText} onClick={() => setShowText(value => !value)}>{showText ? 'Hide summary' : 'Show summary'}</button>
      </div>
      {status && <p role="status" className="hint">{status}</p>}
      {showText && <pre className="code-output" aria-label="Report summary">{summary}</pre>}
      <ul>
        <li>File a complaint at <a href={REPORT_LINKS.cybercrime} target="_blank" rel="noopener noreferrer">cybercrime.gov.in</a></li>
        <li>Report the call or SMS on <a href={REPORT_LINKS.chakshu} target="_blank" rel="noopener noreferrer">Sanchar Saathi Chakshu</a></li>
      </ul>
      <p className="hint">SATARK sends nothing. You choose what to submit.</p>
    </section>
  );
}
