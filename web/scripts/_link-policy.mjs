import { readFileSync } from 'node:fs';
import { scoreUrl, scoreHost } from '../src/lib/learned-models.mjs';
import { analyzeLocally } from '../src/lib/local-analysis.mjs';
const load = f => readFileSync(f, 'utf8').split(/\r?\n/).filter(u => /^https?:\/\//.test(u));
const sets = { phishing: load(process.argv[2]), genuine: load(process.argv[3]) };
for (const [name, urls] of Object.entries(sets)) {
  const c = { n: urls.length, app40: 0, appAny: 0, bothHigh: 0, eitherHigh: 0, hostHigh: 0, fullHigh: 0, combo: {} };
  for (const u of urls) {
    const r = analyzeLocally(u); c.app40 += r.risk_score >= 40; c.appAny += r.risk_score > 0;
    let h = null; try { h = scoreHost(new URL(u).hostname); } catch {}
    const f = scoreUrl(u);
    const hh = h?.band === 'high', fh = f?.band === 'high';
    c.hostHigh += hh; c.fullHigh += fh; c.bothHigh += hh && fh; c.eitherHigh += hh || fh;
  }
  const p = x => (100 * x / c.n).toFixed(1) + '%';
  console.log(`${name} (n=${c.n}): app 40+ ${p(c.app40)} | app any ${p(c.appAny)} | host high ${p(c.hostHigh)} | full high ${p(c.fullHigh)} | both high ${p(c.bothHigh)} | either high ${p(c.eitherHigh)}`);
}
