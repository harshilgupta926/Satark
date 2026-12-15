// Email model score + product score for held-out emails, with a tune/report split by text hash.
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { scoreMessage } from '../src/lib/learned-models.mjs';
import { analyzeLocally } from '../src/lib/local-analysis.mjs';
const rows = readFileSync(process.argv[2], 'utf8').trim().split('\n').map(l => JSON.parse(l));
const out = rows.map(r => { const m = scoreMessage(r.text.replace(/https?:\/\/[^\s<>"']{1,2048}/gi, ' ')); const a = analyzeLocally(r.text);
  return { k: r.kind + ':' + r.source, s: createHash('sha1').update(r.text).digest()[0] & 1, e: m?.model === 'email' ? m.score : null, b: m?.band, p: a.risk_score }; });
process.stdout.write(JSON.stringify(out));
