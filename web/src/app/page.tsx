'use client';

import SiteHeader from './site-header';
import MissionSelect from '../components/mission-select';
import { BookOpen } from '../components/icons';

export default function Home() {
  return (
    <main className="shell">
      <SiteHeader />
      <div className="container" id="main-content" tabIndex={-1}>
        <section className="sentinel-hero" aria-labelledby="hero-title">
          <div className="sentinel-hero-copy">
            <h1 id="hero-title">Pause the panic.<span className="dawn-text">Find the signal.</span></h1>
            <p className="sentinel-lede">Check suspicious messages, links and files in seconds, and see exactly why something looks wrong. When it is more than a scam, FIRSTLIGHT helps your team investigate it.</p>
            <div className="sentinel-hero-actions">
              <a className="sentinel-primary" href="/investigate">Check something now</a>
              <a className="sentinel-secondary" href="/firstlight">Open FIRSTLIGHT</a>
            </div>
          </div>
          {/* A real result for this sample message: the output analyzeLocally gives today. */}
          <aside className="hero-example" aria-label="Example result">
            <div className="hero-example-head"><span>Example check</span><span className="pill hero-example-verdict">Phishing · 90/100</span></div>
            <p className="hero-example-message">“Dear customer, your SBI account will be blocked today. Update your KYC at sbi-kyc-update.top and share the OTP.”</p>
            <div className="hero-example-meter" aria-hidden="true"><span /></div>
            <ul className="hero-example-signs">
              <li>Link pretends to belong to SBI</li>
              <li>Threat to block an account</li>
              <li>Asks you to share an OTP</li>
            </ul>
            <a className="hero-example-link" href="/investigate">Check your own message →</a>
          </aside>
        </section>

        <MissionSelect />

        <section className="sentinel-learning-strip">
          <div className="learning-mark"><BookOpen size={20} aria-hidden="true" /></div><div><div className="sentinel-overline">Academy</div><h2>Learn to spot the pressure.</h2><p>Short lessons and a scam challenge on urgency, impersonation and payment tricks.</p></div><a href="/learn" className="sentinel-secondary">Open the Academy</a>
        </section>
      </div>
    </main>
  );
}
