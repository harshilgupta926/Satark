// Product-level check: share of held-out emails that reach each score band through analyzeLocally.
import { readFileSync } from 'node:fs';
import { analyzeLocally } from '../src/lib/local-analysis.mjs';
const rows = readFileSync(process.argv[2], 'utf8').trim().split('\n').map(l => JSON.parse(l));
const out = {};
for (const row of rows) {
  const r = analyzeLocally(row.text); const sig = r.deterministic_signals || [];
  const key = row.kind + ':' + row.source;
  const o = out[key] ??= { n: 0, s40: 0, s25: 0, emailHigh: 0 };
  o.n++; if (r.risk_score >= 40) o.s40++; if (r.risk_score >= 25) o.s25++;
  if (sig.some(s => s.label?.startsWith('Email wording resembles'))) o.emailHigh++;
}
for (const [k, o] of Object.entries(out)) console.log(k, o.n, '40+', (o.s40 / o.n * 100).toFixed(2) + '%', '25+', (o.s25 / o.n * 100).toFixed(2) + '%', 'emailHigh', (o.emailHigh / o.n * 100).toFixed(2) + '%');
