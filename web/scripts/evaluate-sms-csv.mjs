// Score a labelled CSV of real messages through the whole product (analyzeLocally) and report how often scams and
// genuine messages reach each score band. Nothing leaves the machine.
//
//   node scripts/evaluate-sms-csv.mjs <file.csv> [--text-col text] [--label-col label] [--scam spam,scam,smishing,1]
//
// Example, for "Spam SMS in Hindi Language" (IEEE DataPort, DOI 10.21227/5y8x-n678, CC BY 4.0; sign-in needed to
// download): node scripts/evaluate-sms-csv.mjs ~/Downloads/Hindi.csv
// Column names are matched case-insensitively; by default the first column containing "text", "message" or "sms"
// and the first containing "label", "class" or "category" are used.
import { readFileSync } from 'node:fs';
import { analyzeLocally } from '../src/lib/local-analysis.mjs';

function parseCsv(text) {
  const rows = []; let field = '', row = [], quoted = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quoted) {
      if (c === '"' && text[i + 1] === '"') { field += '"'; i++; } else if (c === '"') quoted = false; else field += c;
    } else if (c === '"') quoted = true;
    else if (c === ',') { row.push(field); field = ''; }
    else if (c === '\n') { row.push(field.replace(/\r$/, '')); rows.push(row); row = []; field = ''; }
    else field += c;
  }
  if (field || row.length) { row.push(field); rows.push(row); }
  return rows;
}

const args = process.argv.slice(2);
const file = args.find(a => !a.startsWith('--'));
if (!file) { console.error('usage: node scripts/evaluate-sms-csv.mjs <file.csv> [--text-col X] [--label-col Y] [--scam a,b]'); process.exit(2); }
const opt = name => { const i = args.indexOf('--' + name); return i >= 0 ? args[i + 1] : null; };
const [header, ...body] = parseCsv(readFileSync(file, 'utf8').replace(/^﻿/, ''));
const names = header.map(h => h.trim().toLowerCase());
const pick = (wanted, hints) => wanted ? names.indexOf(wanted.toLowerCase()) : names.findIndex(n => hints.some(h => n.includes(h)));
const textCol = pick(opt('text-col'), ['text', 'message', 'sms', 'content']);
const labelCol = pick(opt('label-col'), ['label', 'class', 'category', 'type']);
if (textCol < 0 || labelCol < 0) { console.error('could not find text/label columns in: ' + header.join(', ')); process.exit(2); }
const scamValues = new Set((opt('scam') || 'spam,scam,smishing,fraud,phishing,1').split(',').map(v => v.trim().toLowerCase()));

const tally = { scam: { n: 0, s40: 0, s25: 0, any: 0 }, genuine: { n: 0, s40: 0, s25: 0, any: 0 } };
for (const row of body) {
  if (row.length <= Math.max(textCol, labelCol) || !row[textCol]?.trim()) continue;
  const kind = scamValues.has(row[labelCol].trim().toLowerCase()) ? 'scam' : 'genuine';
  const score = analyzeLocally(row[textCol]).risk_score;
  const t = tally[kind]; t.n++; t.s40 += score >= 40; t.s25 += score >= 25; t.any += score > 0;
}
const pct = (a, b) => b ? (100 * a / b).toFixed(2) + '%' : 'n/a';
for (const [kind, t] of Object.entries(tally)) {
  console.log(`${kind} (n=${t.n}): score 40+ ${pct(t.s40, t.n)} | 25+ ${pct(t.s25, t.n)} | any warning ${pct(t.any, t.n)}`);
}
