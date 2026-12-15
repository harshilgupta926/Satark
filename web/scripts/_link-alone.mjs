// node scripts/_link-alone.mjs <threshold> [candidate.json] — whole-link-alone rule on fresh genuine links.
import { readFileSync } from 'node:fs';
import { MODELS, scoreUrl, scoreHost } from '../src/lib/learned-models.mjs';
const T = Number(process.argv[2]);
if (process.argv[3]) MODELS.url_full = JSON.parse(readFileSync(process.argv[3], 'utf8'));
const urls = (process.env.HOLDOUT_ONLY ? ['benign_deeplinks_holdout.tsv', 'benign_auth_pages_holdout.tsv'] : ['benign_deeplinks_holdout.tsv', 'benign_auth_pages_holdout.tsv', 'benign_deeplinks_train.tsv', 'benign_auth_pages_train.tsv'])
  .flatMap(f => readFileSync(`../ml/.datasets/commoncrawl3/${f}`, 'utf8').split(/\r?\n/).map(l => l.split('\t')[1]).filter(Boolean));
let alone = 0, both = 0, n = 0;
for (const u of urls) { let h; try { h = scoreHost(new URL(u).hostname); } catch { continue; } const f = scoreUrl(u); n++;
  alone += (f?.score ?? 0) >= T; both += f?.band === 'high' && h?.band === 'high'; }
console.log(`fresh genuine links n=${n}: both-high ${(100*both/n).toFixed(2)}% | alone>=${T} ${(100*alone/n).toFixed(2)}% | union ${(100*(alone+both)/n).toFixed(2)}% (upper bound)`);
