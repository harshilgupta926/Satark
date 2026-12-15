// Usage: node scripts/_link-cand.mjs [candidate.json]  — product-level link results on held-out sets.
import { readFileSync, existsSync } from 'node:fs';
import { MODELS, scoreUrl, scoreHost } from '../src/lib/learned-models.mjs';
import { analyzeLocally } from '../src/lib/local-analysis.mjs';
if (process.argv[2]) MODELS.url_full = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const lines = f => existsSync(f) ? readFileSync(f, 'utf8').split(/\r?\n/).filter(Boolean) : [];
const tsv = dirs => dirs.flatMap(d => ['benign_deeplinks_holdout.tsv', 'benign_auth_pages_holdout.tsv'].flatMap(f => lines(`../ml/.datasets/${d}/${f}`).map(l => l.split('\t')[1]))).filter(Boolean);
const sets = {
  phish: lines('../.work/data/eval-phish-links-v6.txt'),
  deep12k: tsv(['commoncrawl', 'commoncrawl2']),
  deepNew: tsv(['commoncrawl3']),
  crux: lines('../.work/data/crux-heldout-subdomain-hosts.txt').filter((_, i) => i % 5 === 0).map(h => `https://${h}/`),
  maj: lines('../.work/cand/popular-holdout-v6.txt').filter((_, i) => i % 12 === 0).map(l => `https://${l.split('\t')[1]}/`),
};
console.log('url_full model:', MODELS.url_full.name, MODELS.url_full.thresholds);
for (const [k, urls] of Object.entries(sets)) {
  if (!urls.length) continue;
  let fh = 0, both = 0, a40 = 0;
  for (const u of urls) {
    let host; try { host = new URL(u).hostname; } catch { continue; }
    const f = scoreUrl(u), h = scoreHost(host);
    fh += f?.band === 'high'; both += f?.band === 'high' && h?.band === 'high';
    a40 += analyzeLocally(u).risk_score >= 40;
  }
  const p = x => (100 * x / urls.length).toFixed(2) + '%';
  console.log(`${k} n=${urls.length}: whole-link high ${p(fh)} | both high ${p(both)} | app 40+ ${p(a40)}`);
}
