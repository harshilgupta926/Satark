import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { scoreUrl, scoreHost } from '../src/lib/learned-models.mjs';
import { analyzeLocally } from '../src/lib/local-analysis.mjs';
const [, , file, n = '20000'] = process.argv;
// Deterministic sample: lowest SHA-256 of each line.
const lines = [...new Set(readFileSync(file, 'utf8').split(/\r?\n/).filter(l => /^https?:\/\//.test(l)))];
const sample = lines.map(l => [createHash('sha256').update(l).digest('hex'), l]).sort().slice(0, Number(n)).map(x => x[1]);
const c = { full_high: 0, full_elev: 0, full_none: 0, host_high: 0, host_elev: 0, app40: 0, appAny: 0 };
for (const u of sample) {
  const f = scoreUrl(u); if (!f) c.full_none++; else if (f.band === 'high') c.full_high++; else if (f.band === 'elevated') c.full_elev++;
  let h = null; try { h = scoreHost(new URL(u).hostname); } catch {}
  if (h?.band === 'high') c.host_high++; else if (h?.band === 'elevated') c.host_elev++;
  const r = analyzeLocally(u); if (r.risk_score >= 40) c.app40++; if (r.risk_score > 0) c.appAny++;
}
const p = x => (100 * x / sample.length).toFixed(1) + '%';
console.log(`n=${sample.length} of ${lines.length}`);
console.log(`url-full: high ${p(c.full_high)}, elevated ${p(c.full_elev)}, not scored ${p(c.full_none)}`);
console.log(`url-host: high ${p(c.host_high)}, elevated ${p(c.host_elev)}`);
console.log(`whole app on the bare link: score 40+ ${p(c.app40)}, any warning ${p(c.appAny)}`);
