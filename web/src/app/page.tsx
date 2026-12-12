'use client';

import SiteHeader from './site-header';
import MissionSelect from '../components/mission-select';

import IntegrityLedger from '../components/ui/integrity-ledger';
import {
  ArrowUpRight, ScanSearch, BookOpen, LockKeyhole, Eye, ShieldAlert,
  Fingerprint, ListFilter, Radar, Clock3, SearchCheck, UserCheck, ChevronRight,
} from '../components/icons';

const stages = [
  { icon: Fingerprint, name: 'Evidence integrity', text: 'Checks nothing was altered' },
  { icon: ListFilter, name: 'Evidence triage', text: 'Sorts what to look at first' },
  { icon: Radar, name: 'Detection & correlation', text: 'Links signals to evidence' },
  { icon: Clock3, name: 'Timeline', text: 'Rebuilds the order of events' },
  { icon: SearchCheck, name: 'Verification & gaps', text: 'Says what is still unknown' },
];

const tools: Array<[string, string, string, string]> = [
  ['Text & message triage', 'Spot pressure tactics, impersonation cues and risky requests.', '/investigate', 'Open analysis'],
  ['URL review', 'Review a URL as text without automatically visiting it.', '/url', 'Open URL inspector'],
  ['Image check', 'Read an image’s metadata and fingerprint it in your browser. Metadata alone cannot prove a photo is genuine.', '/image-review', 'Open image check'],
  ['QR code decoder', 'See where a QR code points before your phone opens it. SATARK never visits the link.', '/qr', 'Open QR decoder'],
  ['Document review', 'Pull the text out of a PDF, including scanned pages, and flag pressure and payment requests.', '/pdf-review', 'Open document review'],
  ['Video frames', 'Check an MP4 or WebM file and pull up to six frames to look at closely. No deepfake verdicts.', '/media-review', 'Open video frames'],
  ['Cases', 'Keep cases, notes and evidence together, on this device or shared with your team.', '/cases', 'Open cases'],
  ['Reports', 'Export a case as PDF, TXT or JSON, with a fingerprint anyone can use to check it.', '/reports', 'Open reports'],
  ['Linux sensor', 'Watch Linux sign-ins and important system files with SATARK’s lightweight sensor.', '/native-sensor', 'Explore the sensor'],
  ['Academy & scam challenge', 'Practise spotting social-engineering tricks with realistic examples.', '/learn', 'Open the academy'],
];

const principles = [
  { icon: Eye, title: 'Uncertainty stays visible', text: 'Every result shows the signals behind it, and says when it cannot tell.' },
  { icon: LockKeyhole, title: 'Private by default', text: 'Links you check are never visited, and files never leave your device.' },
  { icon: UserCheck, title: 'You stay in control', text: 'Response actions wait for a person to approve them.' },
];

export default function Home() {
  return (
    <main className="shell">
      <SiteHeader />
      <div className="container" id="main-content" tabIndex={-1}>
        <section className="sentinel-hero" aria-labelledby="hero-title">
          <div className="dot-pattern" aria-hidden="true" />
          <div className="sentinel-hero-copy">
            <a className="shiny-pill sentinel-kicker" href="/firstlight"><b>FIRSTLIGHT</b><span className="shiny-text">Evidence-led incident workspace</span><ChevronRight size={14} aria-hidden="true" /></a>
            <h1 id="hero-title">Pause the panic.<span className="dawn-text">Find the signal.</span></h1>
            <p className="sentinel-lede">Investigate suspicious messages, links and files with explainable checks. When an incident goes deeper, FIRSTLIGHT helps reconstruct the timeline, verify evidence and coordinate a human-approved response.</p>
            <div className="sentinel-hero-actions">
              <a className="sentinel-primary" href="/investigate"><ScanSearch size={16} aria-hidden="true" /> Start an investigation</a>
              <a className="sentinel-secondary" href="/firstlight">Open FIRSTLIGHT</a>
            </div>
            <div className="sentinel-trust-line">
              <span><LockKeyhole size={14} aria-hidden="true" /> Links are never opened for you</span>
              <span><UserCheck size={14} aria-hidden="true" /> Human control over response decisions</span>
            </div>
            <p className="field-note sentinel-privacy-note">Checks run in your browser: no account, no AI service, nothing uploaded. Connect a SATARK server to share cases with your team and monitor Linux machines.</p>
          </div>
          <IntegrityLedger />
        </section>

        <MissionSelect />

        <section className="getting-started" aria-labelledby="getting-started-title">
          <div className="getting-started-head">
            <div><div className="sentinel-overline">NEW TO SATARK? · START HERE</div><h2 id="getting-started-title">Your first security check, in three steps.</h2></div>
            <p>No setup required for local checks. Pick a starting point and SATARK will guide you through the result.</p>
          </div>
          <div className="getting-started-grid">
            <a className="getting-started-step" href="/investigate"><b>01</b><strong>Check a message or link</strong><span>Paste suspicious text or a URL. Review the signals before you decide what to do.</span><em>Start a quick check →</em></a>
            <a className="getting-started-step" href="/pdf-review"><b>02</b><strong>Inspect a file</strong><span>Review a PDF, image or QR code without opening unknown destinations.</span><em>Choose a file tool →</em></a>
            <a className="getting-started-step" href="/firstlight"><b>03</b><strong>Investigate an incident</strong><span>Open FIRSTLIGHT to organize evidence, findings and a verified timeline.</span><em>Open FIRSTLIGHT →</em></a>
          </div>
        </section>

        <section className="home-section" aria-labelledby="pipeline-title">
          <div className="sentinel-section-heading">
            <div><div className="sentinel-overline">How FIRSTLIGHT works</div><h2 id="pipeline-title">Five investigation stages, one decision for you.</h2></div>
            <p>Each stage hands its results to the next, and every finding points back to the evidence behind it. The rules are written out and tested, not a black box.</p>
          </div>
          <div className="pipeline-card">
            <div className="dot-pattern" aria-hidden="true" />
            <ol className="pipeline" aria-label="FIRSTLIGHT investigation stages">
              {stages.map(({ icon: Icon, name, text }, index) => (
                <li className="pipeline-node" key={name}>
                  <span className="pipeline-stage" aria-hidden="true">STAGE {index + 1}</span>
                  <span className="pipeline-icon"><Icon size={20} strokeWidth={1.7} aria-hidden="true" /></span>
                  <strong>{name}</strong><small>{text}</small>
                </li>
              ))}
              <li className="pipeline-node is-human">
                <span className="pipeline-stage" aria-hidden="true">YOUR MOVE</span>
                <span className="pipeline-icon"><UserCheck size={20} strokeWidth={1.7} aria-hidden="true" /></span>
                <strong>You approve</strong><small>Nothing runs on its own</small>
              </li>
            </ol>
            <p className="pipeline-caption">Evidence that fails its integrity check is set aside before any finding is made. Response actions on your machines stay off until an administrator turns them on, and each one needs approval.</p>
          </div>
        </section>

        <section className="home-tools" aria-labelledby="capability-title">
          <div className="sentinel-section-heading">
            <div><div className="sentinel-overline">Capability map</div><h2 id="capability-title">Know what is available, and what is not.</h2></div>
            <p>A missing signal never proves content is safe. Each tool states its limits.</p>
          </div>
          <details className="tools-disclosure">
            <summary><span><strong>Browse the full capability map</strong><small>Every tool, its current status and its boundaries</small></span><span className="disclosure-icon" aria-hidden="true">＋</span></summary>
            <div className="tool-grid">
              {tools.map(([title, description, href, action]) => <article className="tool-card" key={title}>
                <h3>{title}</h3><p>{description}</p><a className="text-link" href={href}>{action}</a>
              </article>)}
            </div>
            <div className="tool-boundary"><span aria-hidden="true">i</span><p><strong>Good to know:</strong> SATARK never opens the links you check or runs the files you inspect. Image metadata cannot prove a picture is genuine. Sharing cases with a team needs a SATARK server.</p></div>
          </details>
        </section>

        <section className="sentinel-method" aria-labelledby="method-title">
          <div className="method-intro"><div className="sentinel-overline">The SATARK standard</div><h2 id="method-title">Confidence comes from verification.</h2><p>Security tools should help you think clearly, not make decisions for you.</p><a href="/tools" className="method-link">Explore all capabilities <ArrowUpRight size={15} aria-hidden="true" /></a></div>
          <div className="method-principles">
            {principles.map(({ icon: Icon, title, text }) => <article key={title} className="principle-row"><span className="principle-icon"><Icon size={18} aria-hidden="true" /></span><div><h3>{title}</h3><p>{text}</p></div></article>)}
          </div>
        </section>

        <section className="sentinel-boundary" aria-label="Capability status">
          <div className="boundary-icon"><ShieldAlert size={18} aria-hidden="true" /></div>
          <div><strong>Built for careful decisions, not false certainty.</strong><p>Scanned PDFs can be read with English text recognition. Audio and deepfake detection are not offered. Links and QR codes are never opened. Cases stay on this device unless you connect a server. No warning does not mean something is safe.</p></div>
          <a href="/tools">See every limit <ArrowUpRight size={15} aria-hidden="true" /></a>
        </section>

        <section className="sentinel-learning-strip">
          <div className="learning-mark"><BookOpen size={20} aria-hidden="true" /></div><div><div className="sentinel-overline">Build your instincts</div><h2>Practice spotting the pressure.</h2><p>Learn the patterns behind urgency, impersonation and social engineering in a safe environment.</p></div><a href="/learn" className="sentinel-secondary">Open the academy</a>
        </section>
      </div>
    </main>
  );
}
