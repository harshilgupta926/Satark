'use client';

import { useEffect, useMemo, useRef, useState } from 'react';
import SiteHeader from '../site-header';

type EA = typeof import('../../lib/evidence-assistant.mjs');
type Doc = { id: string; name: string; format: string; text: string; sha256: string; chars: number };
type Cite = { doc: string; start: number; end: number };
type Answer = { question: string; status: 'answered' | 'abstained'; text: string; items: { text: string; cite: Cite; quote: string }[] };
type Item = { id: string; text: string; cites: Cite[]; kind: 'evidence' | 'guidance' | 'gap'; approved: boolean | null; edited: boolean };
type Section = { id: string; title: string; items: Item[] };
type Report = {
  id: string; title: string; status: string; documents: { id: string; name: string; sha256: string }[];
  sections: Section[]; audit: { at: string; who: string; action: string; detail: string }[];
  approval: { reviewer: string; at: string; note: string; hash: string } | null;
};
type Input = { name: string; text: string };
type Summary = { overall: { text: string; cite: Cite }[] };

const MAX_FILE_BYTES = 2 * 1024 * 1024;
const ACCEPT = '.txt,.log,.csv,.json,.eml,.md,text/plain,text/csv,application/json,message/rfc822';
const SUGGESTED = ['How much money was transferred?', 'Which UPI ID received the payment?', 'Which phone number did the caller use?', 'Which link was the victim told to open?', 'Who did the caller pretend to be?'];

const STATE_LABEL: Record<string, string> = {
  draft: 'Draft — not reviewed', in_review: 'In review', approved: 'Approved', rejected: 'Rejected', changed_after_approval: 'Changed after approval — not valid',
};

function download(name: string, mime: string, content: string) {
  const url = URL.createObjectURL(new Blob([content], { type: mime }));
  const link = document.createElement('a');
  link.href = url; link.download = name; document.body.appendChild(link); link.click(); link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export default function EvidenceAssistantPage() {
  const engine = useRef<EA | null>(null);
  const [inputs, setInputs] = useState<Input[]>([]);
  const [docs, setDocs] = useState<Doc[]>([]);
  const [skipped, setSkipped] = useState<{ name: string; reason: string }[]>([]);
  const [pasteName, setPasteName] = useState('');
  const [pasteText, setPasteText] = useState('');
  const [question, setQuestion] = useState('');
  const [answers, setAnswers] = useState<Answer[]>([]);
  const [summary, setSummary] = useState<Summary | null>(null);
  const [report, setReport] = useState<Report | null>(null);
  const [state, setState] = useState('draft');
  const [reviewer, setReviewer] = useState('');
  const [note, setNote] = useState('');
  const [editing, setEditing] = useState<{ id: string; text: string } | null>(null);
  const [viewing, setViewing] = useState<Cite | null>(null);
  const [mask, setMask] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [selfCheck, setSelfCheck] = useState<null | { rows: { q: string; correct: boolean; status: string }[]; metrics: Record<string, number | null> }>(null);
  const markRef = useRef<HTMLElement | null>(null);

  async function load(): Promise<EA> {
    if (!engine.current) engine.current = await import('../../lib/evidence-assistant.mjs');
    return engine.current;
  }

  const index = useMemo(() => (engine.current && docs.length ? engine.current.buildIndex(docs) : null), [docs]);

  useEffect(() => { markRef.current?.scrollIntoView({ block: 'center', behavior: 'auto' }); }, [viewing]);
  useEffect(() => {
    let live = true;
    if (!report || !engine.current) { setState('draft'); return; }
    void engine.current.approvalState(report).then((value: string) => { if (live) setState(value); });
    return () => { live = false; };
  }, [report]);

  function resetOutputs(why: string) {
    const had = answers.length > 0 || summary || report;
    setAnswers([]); setSummary(null); setReport(null); setViewing(null); setEditing(null); setSelfCheck(null);
    if (had) setNotice(why);
  }

  async function rebuild(next: Input[]) {
    setError('');
    const ea = await load();
    const result = await ea.ingestEvidence(next);
    setInputs(next); setDocs(result.documents as Doc[]); setSkipped(result.skipped);
  }

  async function addFiles(files: FileList | null) {
    if (!files?.length) return;
    setBusy(true); setNotice('');
    try {
      const added: Input[] = []; const refused: string[] = [];
      for (const file of Array.from(files)) {
        if (file.size > MAX_FILE_BYTES) { refused.push(`${file.name} is larger than 2 MB.`); continue; }
        if (!/\.(txt|log|csv|json|eml|md)$/i.test(file.name) && !file.type.startsWith('text/')) { refused.push(`${file.name} is not a text, CSV, JSON or email file.`); continue; }
        added.push({ name: file.name, text: await file.text() });
      }
      if (added.length) { resetOutputs('Evidence changed, so earlier answers and the report were cleared.'); await rebuild([...inputs, ...added]); }
      if (refused.length) setError(refused.join(' '));
    } catch { setError('A file could not be read. Try again.'); } finally { setBusy(false); }
  }

  async function addPasted() {
    if (!pasteText.trim()) { setError('Paste some text first.'); return; }
    resetOutputs('Evidence changed, so earlier answers and the report were cleared.');
    await rebuild([...inputs, { name: pasteName.trim() || `pasted-${inputs.length + 1}.txt`, text: pasteText }]);
    setPasteText(''); setPasteName('');
  }

  async function loadSample() {
    const ea = await load();
    resetOutputs('Sample loaded, so earlier answers and the report were cleared.');
    await rebuild(ea.SAMPLE_EVIDENCE.map((item: Input) => ({ ...item })));
    setNotice('Sample case loaded. It is entirely fictional.');
  }

  async function removeDoc(name: string) {
    resetOutputs('Evidence changed, so earlier answers and the report were cleared.');
    await rebuild(inputs.filter(item => item.name !== name));
  }

  async function ask(text: string) {
    const q = text.trim();
    if (!q) return;
    if (!index || !engine.current) { setError('Add evidence first.'); return; }
    setError('');
    const answer = engine.current.answerQuestion(index, q) as Answer;
    setAnswers(current => [answer, ...current]);
    setQuestion('');
    if (report) setNotice('The report was drafted before this question. Draft it again to include the answer.');
  }

  async function summarise() {
    if (!index || !engine.current) { setError('Add evidence first.'); return; }
    setSummary(engine.current.summarize(index) as Summary);
  }

  async function draft() {
    if (!index || !engine.current) { setError('Add evidence first.'); return; }
    setBusy(true); setError('');
    try {
      const built = engine.current.buildReport({
        title: 'Investigation report', documents: docs, index, questions: answers.slice().reverse(),
      }) as unknown as Report;
      setReport(built); setEditing(null); setNotice('Draft ready. Nothing in it counts until a person reviews it.');
    } catch { setError('The report could not be drafted.'); } finally { setBusy(false); }
  }

  function run(action: () => Report | Promise<Report>) {
    setError('');
    void Promise.resolve().then(action).then(next => { if (next) setReport(next); }).catch((cause: unknown) => setError(cause instanceof Error ? cause.message : 'That could not be done.'));
  }

  const ea = engine.current;
  const needReviewer = () => { if (!reviewer.trim()) throw new Error('Enter the reviewer’s name first.'); };
  const allItems = report ? report.sections.flatMap(section => section.items) : [];
  const undecided = allItems.filter(item => item.approved === null).length;
  const docOf = (id: string) => docs.find(d => d.id === id);

  const chip = (cite: Cite) => {
    const label = ea ? ea.citeLabel(cite, docs) : cite.doc;
    return <button key={cite.doc + ':' + cite.start + ':' + cite.end} type="button" className="evidence-chip" onClick={() => setViewing(cite)} aria-label={`Show source ${label}`}>{label}</button>;
  };

  const viewDoc = viewing ? docOf(viewing.doc) : null;
  const windowStart = viewing ? Math.max(0, viewing.start - 1200) : 0;

  async function runSelfCheck() {
    const lib = await load();
    const sample = await lib.ingestEvidence(lib.SAMPLE_EVIDENCE);
    const result = lib.evaluateAnswers(lib.buildIndex(sample.documents), lib.SAMPLE_GOLDEN);
    const { rows, ...metrics } = result;
    setSelfCheck({ rows: rows.map((r: { q: string; correct: boolean; status: string }) => ({ q: r.q, correct: r.correct, status: r.status })), metrics: metrics as Record<string, number | null> });
  }

  const pct = (value: number | null | undefined) => (value === null || value === undefined ? 'n/a' : Math.round(value * 100) + '%');
  const reportCheck = report && ea ? ea.evaluateReport(report, docs) : null;
  const exportable = Boolean(report && ea);

  return (
    <main className="shell">
      <SiteHeader />
      <div className="container subpage evidence-page" id="main-content" tabIndex={-1}>
        <div className="eyebrow">Investigation</div>
        <h1>Evidence <span>assistant.</span></h1>
        <p className="lead">Add messages, statements and logs. Ask questions and draft a report in which every line links back to the exact words it came from. It runs on this device and sends nothing anywhere.</p>

        <section className="form-panel" aria-labelledby="ev-add">
          <div className="panel-kicker">1 · Evidence</div>
          <h2 id="ev-add">Add what you have</h2>
          <label className="field-label" htmlFor="ev-files">Files (text, CSV, JSON, email; up to 2 MB each)</label>
          <input id="ev-files" type="file" multiple accept={ACCEPT} disabled={busy} onChange={event => { void addFiles(event.target.files); event.target.value = ''; }} />
          <label className="field-label" htmlFor="ev-name">Or paste text</label>
          <input id="ev-name" type="text" placeholder="Name, for example caller-sms" value={pasteName} maxLength={80} onChange={event => setPasteName(event.target.value)} />
          <textarea aria-label="Pasted evidence" rows={5} value={pasteText} maxLength={400000} onChange={event => setPasteText(event.target.value)} placeholder="Paste a message, chat, statement or email" />
          <div className="actions">
            <button type="button" className="btn btn-primary" onClick={() => void addPasted()} disabled={busy || !pasteText.trim()}>Add pasted text</button>
            <button type="button" className="btn btn-secondary" onClick={() => void loadSample()} disabled={busy}>Try a sample case</button>
          </div>
          {error && <p className="error-message" role="alert">{error}</p>}
          {notice && <p className="success-message" role="status">{notice}</p>}
          {skipped.length > 0 && <ul className="result-list">{skipped.map(item => <li key={item.name + item.reason} data-severity="low">{item.name}: {item.reason}</li>)}</ul>}
          {docs.length > 0 && (
            <ul className="evidence-docs" aria-label="Evidence added">
              {docs.map(doc => {
                const info = ea?.understandDocument(doc);
                return (
                  <li key={doc.id}>
                    <div><strong>{doc.id} · {doc.name}</strong><span className="hint"> {info?.type} · {doc.chars.toLocaleString()} characters · SHA-256 {doc.sha256.slice(0, 10)}…</span>
                      {info && info.sensitive.length > 0 && <span className="pill" data-risk="medium"> contains ID or card numbers</span>}</div>
                    <div className="actions">
                      <button type="button" className="btn btn-secondary" onClick={() => setViewing({ doc: doc.id, start: 0, end: Math.min(doc.text.length, 1) })}>View</button>
                      <button type="button" className="btn btn-secondary" onClick={() => void removeDoc(doc.name)}>Remove</button>
                    </div>
                  </li>
                );
              })}
            </ul>
          )}
        </section>

        {viewDoc && viewing && (
          <section className="info-panel source-viewer" aria-label={`Source ${viewDoc.name}`}>
            <div className="panel-heading"><h3>{viewDoc.id} · {viewDoc.name}</h3><button type="button" className="btn btn-secondary" onClick={() => setViewing(null)}>Close</button></div>
            <pre>
              {windowStart > 0 && '…'}{viewDoc.text.slice(windowStart, viewing.start)}
              <mark ref={node => { markRef.current = node; }}>{viewDoc.text.slice(viewing.start, viewing.end)}</mark>
              {viewDoc.text.slice(viewing.end, viewing.end + 1200)}{viewing.end + 1200 < viewDoc.text.length && '…'}
            </pre>
            <p className="hint">The highlighted words are exactly what the report or answer quotes.</p>
          </section>
        )}

        <section className="form-panel" aria-labelledby="ev-ask">
          <div className="panel-kicker">2 · Questions</div>
          <h2 id="ev-ask">Ask about the evidence</h2>
          <form onSubmit={event => { event.preventDefault(); void ask(question); }}>
            <label className="field-label" htmlFor="ev-q">Your question</label>
            <input id="ev-q" type="text" value={question} maxLength={300} disabled={!docs.length} placeholder={docs.length ? 'For example: How much money was lost?' : 'Add evidence first'} onChange={event => setQuestion(event.target.value)} />
            <div className="actions">
              <button type="submit" className="btn btn-primary" disabled={!docs.length || !question.trim()}>Ask</button>
              <button type="button" className="btn btn-secondary" onClick={() => void summarise()} disabled={!docs.length}>Summarise the evidence</button>
            </div>
          </form>
          {docs.length > 0 && <div className="chip-row">{SUGGESTED.map(text => <button key={text} type="button" className="evidence-chip" onClick={() => void ask(text)}>{text}</button>)}</div>}
          {summary && (
            <div className="info-panel"><h3>Summary — quoted from the evidence</h3>
              <ul className="result-list">{summary.overall.map(item => <li key={item.cite.doc + item.cite.start}>“{item.text}” {chip(item.cite)}</li>)}</ul>
            </div>
          )}
          {answers.map((answer, position) => (
            <div key={position + answer.question} className="info-panel qa-answer" data-risk={answer.status === 'answered' ? undefined : 'low'}>
              <p><strong>{answer.question}</strong></p>
              <p>{answer.text}</p>
              {answer.items.length > 0 && <p>{answer.items.map(item => chip(item.cite))}</p>}
              {answer.status === 'abstained' && <p className="hint">SATARK would rather say nothing than guess.</p>}
            </div>
          ))}
        </section>

        <section className="form-panel" aria-labelledby="ev-report">
          <div className="panel-kicker">3 · Report</div>
          <h2 id="ev-report">Draft, review and approve</h2>
          <p className="muted">The draft is made only from quoted evidence. A person must review every line before it can be approved.</p>
          <div className="actions">
            <button type="button" className="btn btn-primary" onClick={() => void draft()} disabled={busy || !docs.length}>{report ? 'Draft again (discards review)' : 'Draft the report'}</button>
          </div>
          {report && ea && (
            <>
              <p><span className="pill" data-risk={state === 'approved' ? 'low' : state === 'changed_after_approval' || state === 'rejected' ? 'high' : 'medium'}>{STATE_LABEL[state] ?? state}</span>
                {report.approval && state === 'approved' && <span className="hint"> by {report.approval.reviewer}, {new Date(report.approval.at).toLocaleString()}</span>}</p>
              {reportCheck && <p className="hint">Self-check: {reportCheck.citations} source links, {pct(reportCheck.citationValidity)} valid; {reportCheck.uncitedEvidenceItems} evidence lines without a source; quotes match their source {pct(reportCheck.quoteFaithfulness)}.</p>}
              {report.sections.map(section => (
                <div className="info-panel" key={section.id}>
                  <div className="panel-heading"><h3>{section.title}</h3>
                    {report.status === 'in_review' && section.items.length > 0 && (
                      <button type="button" className="btn btn-secondary" onClick={() => run(() => { needReviewer(); let next = report; for (const item of section.items) if (item.approved === null) next = ea.reviewItem(next, item.id, 'approve', reviewer); return next; })}>Approve section</button>
                    )}
                  </div>
                  {section.items.length === 0 && <p className="hint">Nothing recorded.</p>}
                  <ul className="report-items">
                    {section.items.map(item => (
                      <li key={item.id} data-decision={item.approved === null ? 'pending' : item.approved ? 'approved' : 'rejected'}>
                        {editing?.id === item.id ? (
                          <div>
                            <textarea aria-label="Edit line" rows={3} value={editing.text} maxLength={2000} onChange={event => setEditing({ id: item.id, text: event.target.value })} />
                            <div className="actions">
                              <button type="button" className="btn btn-primary" onClick={() => run(() => { const next = ea.editItem(report, item.id, editing.text, reviewer.trim() || 'author'); setEditing(null); return next; })}>Save</button>
                              <button type="button" className="btn btn-secondary" onClick={() => setEditing(null)}>Cancel</button>
                            </div>
                          </div>
                        ) : (
                          <>
                            <span>{item.text}</span>{item.edited && <span className="hint"> (edited, not checked against the source)</span>}
                            {item.kind === 'guidance' && <span className="pill"> guidance</span>}
                            {item.cites.map(cite => chip(cite))}
                            <span className="item-actions">
                              {report.status !== 'approved' && <button type="button" className="btn btn-secondary" onClick={() => setEditing({ id: item.id, text: item.text })}>Edit</button>}
                              {report.status === 'in_review' && <>
                                <button type="button" className="btn btn-secondary" aria-pressed={item.approved === true} onClick={() => run(() => { needReviewer(); return ea.reviewItem(report, item.id, 'approve', reviewer); })}>Approve</button>
                                <button type="button" className="btn btn-secondary" aria-pressed={item.approved === false} onClick={() => run(() => { needReviewer(); return ea.reviewItem(report, item.id, 'reject', reviewer); })}>Reject</button>
                              </>}
                            </span>
                          </>
                        )}
                      </li>
                    ))}
                  </ul>
                </div>
              ))}

              <div className="info-panel">
                <h3>Sign-off</h3>
                <label className="field-label" htmlFor="ev-reviewer">Reviewer name</label>
                <input id="ev-reviewer" type="text" value={reviewer} maxLength={80} onChange={event => setReviewer(event.target.value)} />
                <label className="field-label" htmlFor="ev-note">Note (optional)</label>
                <input id="ev-note" type="text" value={note} maxLength={500} onChange={event => setNote(event.target.value)} />
                <div className="actions">
                  {report.status === 'draft' && <button type="button" className="btn btn-primary" onClick={() => run(() => ea.submitForReview(report, reviewer.trim() || 'author'))}>Submit for review</button>}
                  {report.status === 'in_review' && <>
                    <button type="button" className="btn btn-primary" onClick={() => run(() => { needReviewer(); return ea.approveReport(report, reviewer, note); })} disabled={undecided > 0}>Approve report{undecided > 0 ? ` (${undecided} undecided)` : ''}</button>
                    <button type="button" className="btn btn-secondary" onClick={() => run(() => { needReviewer(); return ea.rejectReport(report, reviewer, note); })}>Reject report</button>
                  </>}
                  {(report.status === 'approved' || report.status === 'rejected') && <button type="button" className="btn btn-secondary" onClick={() => run(() => ({ ...report, status: 'draft', approval: null }))}>Reopen as draft</button>}
                </div>
                <label className="checkbox-row"><input type="checkbox" checked={mask} onChange={event => setMask(event.target.checked)} /> Mask Aadhaar, PAN and card numbers in exports</label>
                <div className="actions">
                  <button type="button" className="btn btn-secondary" disabled={!exportable} onClick={() => download(`${state === 'approved' ? 'report' : 'DRAFT-report'}.html`, 'text/html', ea.renderReportHtml(report, docs, { mask }))}>Download {state === 'approved' ? 'approved report' : 'draft'} (HTML)</button>
                  <button type="button" className="btn btn-secondary" disabled={!exportable} onClick={() => download(`${state === 'approved' ? 'report' : 'DRAFT-report'}.md`, 'text/markdown', ea.renderReportMarkdown(report, docs, { mask }))}>Download {state === 'approved' ? 'approved report' : 'draft'} (Markdown)</button>
                </div>
                <details><summary>Activity log ({report.audit.length})</summary>
                  <ul>{report.audit.map((entry, i) => <li key={i} className="hint">{new Date(entry.at).toLocaleString()} · {entry.who} · {entry.action.replace(/_/g, ' ')}</li>)}</ul>
                </details>
              </div>
            </>
          )}
        </section>

        <section className="form-panel" aria-labelledby="ev-eval">
          <div className="panel-kicker">4 · Accuracy check</div>
          <h2 id="ev-eval">Test the assistant</h2>
          <p className="muted">Runs eight known questions against the fictional sample case and scores the answers, source links and refusals. It is a quick check that the tool is working, not proof of accuracy on your evidence.</p>
          <div className="actions"><button type="button" className="btn btn-secondary" onClick={() => void runSelfCheck()}>Run the sample test</button></div>
          {selfCheck && (
            <div className="info-panel" role="status">
              <p>Correct answers {pct(selfCheck.metrics.answerAccuracy)} · correct refusals {pct(selfCheck.metrics.abstentionAccuracy)} · valid source links {pct(selfCheck.metrics.citationValidity)} · answers supported by their quotes {pct(selfCheck.metrics.meanGroundedness)}</p>
              <ul className="result-list">{selfCheck.rows.map(row => <li key={row.q} data-severity={row.correct ? 'info' : 'high'}>{row.correct ? 'Pass' : 'Fail'} · {row.q} ({row.status})</li>)}</ul>
            </div>
          )}
        </section>
      </div>
    </main>
  );
}
