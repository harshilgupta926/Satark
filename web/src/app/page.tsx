'use client';

import SiteHeader from './site-header';
import MissionSelect from '../components/mission-select';
import { ScanSearch, BookOpen } from '../components/icons';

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
              <a className="sentinel-primary" href="/investigate"><ScanSearch size={16} aria-hidden="true" /> Check something now</a>
              <a className="sentinel-secondary" href="/firstlight">Open FIRSTLIGHT</a>
            </div>
          </div>
        </section>

        <MissionSelect />

        <section className="sentinel-learning-strip">
          <div className="learning-mark"><BookOpen size={20} aria-hidden="true" /></div><div><div className="sentinel-overline">Academy</div><h2>Learn to spot the pressure.</h2><p>Short lessons and a scam challenge on urgency, impersonation and payment tricks.</p></div><a href="/learn" className="sentinel-secondary">Open the Academy</a>
        </section>
      </div>
    </main>
  );
}
