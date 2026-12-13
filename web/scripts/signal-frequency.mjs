// How often each warning sign fires on scam vs genuine rows of a labelled CSV (text,label columns).
// Usage: node scripts/signal-frequency.mjs <csv>
import { readFileSync } from 'node:fs';
import { analyzeLocally } from '../src/lib/local-analysis.mjs';

const text = readFileSync(process.argv[2], 'utf8');
const lines = [];
let field = '', row = [], quoted = false;
for (let i = 0; i < text.length; i += 1) {
  const c = text[i];
  if (quoted) { if (c === '"' && text[i + 1] === '"') { field += '"'; i += 1; } else if (c === '"') quoted = false; else field += c; }
  else if (c === '"') quoted = true;
  else if (c === ',') { row.push(field); field = ''; }
  else if (c === '\n') { row.push(field.replace(/\r$/, '')); lines.push(row); row = []; field = ''; }
  else field += c;
}
const [header, ...body] = lines;
const ti = header.indexOf('text'), li = header.indexOf('label');
const counts = {};
const totals = { scam: 0, safe: 0 };
for (const r of body) {
  if (r.length !== header.length) continue;
  const label = r[li] === 'scam' ? 'scam' : 'safe';
  totals[label] += 1;
  const result = analyzeLocally(r[ti]);
  for (const name of new Set(result.evidence.map(s => `${s.label} [${s.severity}]`))) {
    counts[name] ??= { scam: 0, safe: 0 };
    counts[name][label] += 1;
  }
}
for (const [name, c] of Object.entries(counts).sort((a, b) => (b[1].scam + b[1].safe) - (a[1].scam + a[1].safe))) {
  console.log(`${(c.scam / totals.scam * 100).toFixed(1).padStart(5)}% scam  ${(c.safe / totals.safe * 100).toFixed(1).padStart(5)}% genuine  ${name}`);
}
