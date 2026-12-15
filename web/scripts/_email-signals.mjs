import { readFileSync } from 'node:fs';
import { analyzeLocally } from '../src/lib/local-analysis.mjs';
const rows = readFileSync(process.argv[2], 'utf8').trim().split('\n').map(l => JSON.parse(l)).filter(r => r.source === (process.argv[3] || 'CEAS_08') && r.kind === (process.argv[4] || 'legit'));
const counts = {}; let n = 0; const examples = {};
for (const row of rows) {
  const r = analyzeLocally(row.text);
  if (r.risk_score < 40) continue;
  n++;
  for (const s of new Set(r.deterministic_signals || [])) {
    counts[s] = (counts[s] || 0) + 1;
    if (!examples[s]) examples[s] = row.text.slice(0, 90);
  }
}
console.log('40+ rows', n, 'of', rows.length);
for (const [k, v] of Object.entries(counts).sort((a, b) => b[1] - a[1]).slice(0, 25)) console.log(v, k, '|', String(examples[k]).slice(0, 90));
