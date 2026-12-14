'use client';

import { useEffect, useState } from 'react';
import { buildFeedback, clearFeedback, exportFeedback, readFeedback, saveFeedback } from '../lib/result-feedback.mjs';

type Props = { idPrefix: string; verdict: string; score: number; signs: string[]; text: string; sender?: string };

// Lets a person say a result was wrong. Saved in this browser only; they can download the
// reports to send to whoever runs SATARK, or delete them.
export default function ResultFeedback({ idPrefix, verdict, score, signs, text, sender }: Props) {
  const flagged = score >= 40;
  const [includeText, setIncludeText] = useState(false);
  const [status, setStatus] = useState('');
  const [count, setCount] = useState(0);

  useEffect(() => { setCount(readFeedback(window.localStorage).length); }, []);
  useEffect(() => { setStatus(''); }, [text, verdict, score]);

  function report() {
    try {
      const total = saveFeedback(window.localStorage, buildFeedback({
        verdict, score, signs, text, sender, includeText, correctLabel: flagged ? 'genuine' : 'scam',
      }));
      setCount(total);
      setStatus('Saved on this device. Thank you; reports like this are how the checks get better.');
    } catch {
      setStatus('Could not save the report. Browser storage may be full or turned off.');
    }
  }

  function download() {
    const blob = new Blob([exportFeedback(readFeedback(window.localStorage))], { type: 'application/json;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url; a.download = 'satark-result-reports.json'; a.style.display = 'none';
    document.body.appendChild(a); a.click(); a.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    setStatus('Your reports were sent to the browser download manager.');
  }

  function remove() {
    clearFeedback(window.localStorage);
    setCount(0);
    setStatus('Your saved reports were deleted from this device.');
  }

  const headingId = idPrefix + '-feedback-title';
  return (
    <section className="notice-panel result-feedback" aria-labelledby={headingId}>
      <h3 id={headingId}>Is this result wrong?</h3>
      <p>{flagged ? 'If you know this message is genuine, tell us.' : 'If you know this message is a scam, tell us.'} The report stays on this device.</p>
      <label className="checkbox-row" htmlFor={idPrefix + '-feedback-text'}>
        <input id={idPrefix + '-feedback-text'} type="checkbox" checked={includeText} onChange={event => setIncludeText(event.target.checked)} />
        Include the message text in my report (remove names and account numbers first if you can)
      </label>
      <div className="actions">
        <button type="button" className="btn btn-secondary" onClick={report}>{flagged ? 'It is genuine' : 'It is a scam'}</button>
        {count > 0 && <>
          <button type="button" className="btn btn-secondary" onClick={download}>Download my reports ({count})</button>
          <button type="button" className="btn btn-ghost" onClick={remove}>Delete my reports</button>
        </>}
      </div>
      {status && <p className="hint" role="status">{status}</p>}
    </section>
  );
}
