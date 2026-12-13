// Run SATARK's in-browser analysis on the "Indian Scam SMS (synthetic, audited)" set
// (Hugging Face Ridham115/indian-scam-sms-synthetic-audited, CC BY 4.0).
//
// Every message in that set was written by a language model and then audited for label
// noise, so the results are a stress test of Indian-language coverage and of look-alike
// genuine messages, not a measure of real-world accuracy.
//
// Usage: node scripts/evaluate-indian-sms-stress.mjs <synthetic_audited.csv> [out.json]
import { readFileSync, writeFileSync } from 'node:fs';
import { analyzeLocally } from '../src/lib/local-analysis.mjs';

function parseCsv(text) {
  const rows = [];
  let field = '', row = [], quoted = false;
  for (let i = 0; i < text.length; i += 1) {
    const char = text[i];
    if (quoted) {
      if (char === '"' && text[i + 1] === '"') { field += '"'; i += 1; }
      else if (char === '"') quoted = false;
      else field += char;
    } else if (char === '"') quoted = true;
    else if (char === ',') { row.push(field); field = ''; }
    else if (char === '\n') { row.push(field.replace(/\r$/, '')); rows.push(row); row = []; field = ''; }
    else field += char;
  }
  if (field || row.length) { row.push(field); rows.push(row); }
  const [header, ...body] = rows;
  return body.filter(r => r.length === header.length).map(r => Object.fromEntries(header.map((h, i) => [h, r[i]])));
}

const [, , input, output] = process.argv;
if (!input) {
  console.error('usage: node scripts/evaluate-indian-sms-stress.mjs <synthetic_audited.csv> [out.json]');
  process.exit(2);
}
const rows = parseCsv(readFileSync(input, 'utf8'));
const groups = {};
const misses = [];
const falseAlarms = [];
for (const row of rows) {
  const result = analyzeLocally(row.text);
  const warned = result.risk_score > 0;
  const flagged = result.risk_score >= 40;
  const scam = row.label === 'scam';
  for (const key of ['all', `language:${row.language}`, `type:${scam ? row.scam_type : 'genuine'}`]) {
    const group = groups[key] ??= { scam: 0, scam_warned: 0, scam_flagged: 0, genuine: 0, genuine_warned: 0, genuine_flagged: 0 };
    if (scam) { group.scam += 1; group.scam_warned += warned ? 1 : 0; group.scam_flagged += flagged ? 1 : 0; }
    else { group.genuine += 1; group.genuine_warned += warned ? 1 : 0; group.genuine_flagged += flagged ? 1 : 0; }
  }
  if (scam && !flagged && misses.length < 15) misses.push({ language: row.language, type: row.scam_type, score: result.risk_score, text: row.text.slice(0, 160) });
  if (!scam && flagged && falseAlarms.length < 15) falseAlarms.push({ language: row.language, score: result.risk_score, text: row.text.slice(0, 160) });
}
const summary = Object.fromEntries(Object.entries(groups).sort().map(([key, g]) => [key, {
  scams: g.scam, scams_any_warning: g.scam ? +(g.scam_warned / g.scam).toFixed(3) : null,
  scams_score_40: g.scam ? +(g.scam_flagged / g.scam).toFixed(3) : null,
  genuine: g.genuine, genuine_any_warning: g.genuine ? +(g.genuine_warned / g.genuine).toFixed(3) : null,
  genuine_score_40: g.genuine ? +(g.genuine_flagged / g.genuine).toFixed(3) : null,
}]));
const report = {
  dataset: 'Ridham115/indian-scam-sms-synthetic-audited @45e92c38 (CC BY 4.0); LLM-written, audited',
  note: 'Synthetic stress test, not accuracy evidence. any_warning: at least one warning sign shown; score_40: score of 40 or more.',
  summary, sample_misses: misses, sample_false_alarms: falseAlarms,
};
if (output) writeFileSync(output, JSON.stringify(report, null, 2) + '\n');
console.log(JSON.stringify(summary, null, 2));
