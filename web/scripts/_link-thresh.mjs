import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { gunzipSync } from 'node:zlib';
import { MODELS, scoreUrl, scoreHost } from '../src/lib/learned-models.mjs';
if (process.argv[2]) MODELS.url_full = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const D = '../.work/data/', DS = '../ml/.datasets/';
const lines = f => readFileSync(f, 'utf8').split(/\r?\n/).filter(Boolean);
const half = s => createHash('sha1').update(s).digest()[0] & 1; // 0 = tune, 1 = report
const reg = h => h.split('.').slice(-2).join('.');
const phish = lines(D + 'eval-phish-links-v6.txt').filter(u => /^https?:/.test(u));
const deep = [...['commoncrawl', 'commoncrawl2'].flatMap(d => ['benign_deeplinks_holdout.tsv', 'benign_auth_pages_holdout.tsv'].flatMap(f => lines(DS + d + '/' + f).map(l => l.split('\t')[1])))].filter(Boolean);
const crux = lines(D + 'crux-heldout-subdomain-hosts.txt').filter((_, i) => i % 5 === 0).map(h => 'https://' + h + '/');
const maj = lines('../.work/cand/popular-holdout-v6.txt').filter((_, i) => i % 12 === 0).map(l => 'https://' + l.split('\t')[1] + '/');
const sets = { phish, deep, crux, maj };
const out = {};
for (const [k, urls] of Object.entries(sets)) {
  out[k] = urls.map(u => { let host; try { host = new URL(u).hostname; } catch { return null; }
    const f = scoreUrl(u), h = scoreHost(host);
    return { s: half(reg(host)), f: f?.score ?? 0, fb: f?.band, h: h?.score ?? 0, hb: h?.band }; }).filter(Boolean);
  console.error(k, out[k].length);
}
process.stdout.write(JSON.stringify(out));
