import { readFileSync } from 'node:fs';
import { analyzeLocally } from '../src/lib/local-analysis.mjs';
for (const [name, file, toUrl] of [['phishing (held out)', process.argv[2], x => x], ['genuine deep links', process.argv[3], x => x],
  ['genuine CrUX subdomain hosts', process.argv[4], h => 'https://' + h + '/'], ['genuine Majestic homepages (reserved)', process.argv[5], l => 'https://' + l.split('\t')[1] + '/']]) {
  let urls = readFileSync(file, 'utf8').split(/\r?\n/).filter(Boolean).map(toUrl).filter(u => /^https?:\/\/\S+$/.test(u));
  urls = urls.slice(0, 40000);
  let s40 = 0, both = 0;
  for (const u of urls) { const r = analyzeLocally(u); s40 += r.risk_score >= 40; both += r.evidence.some(e => e.label === 'Its web address also matches known phishing sites'); }
  console.log(`${name} (n=${urls.length}): score 40+ ${(100 * s40 / urls.length).toFixed(2)}%, both models high ${(100 * both / urls.length).toFixed(2)}%`);
}
