import { readFileSync } from 'node:fs';
import { analyzeLocally } from '../src/lib/local-analysis.mjs';
function parseCsv(t){const rows=[];let f='',r=[],q=false;for(let i=0;i<t.length;i++){const c=t[i];if(q){if(c==='"'&&t[i+1]==='"'){f+='"';i++;}else if(c==='"')q=false;else f+=c;}else if(c==='"')q=true;else if(c===','){r.push(f);f='';}else if(c==='\n'){r.push(f.replace(/\r$/,''));rows.push(r);r=[];f='';}else f+=c;}if(f||r.length){r.push(f);rows.push(r);}const[h,...b]=rows;return b.filter(x=>x.length===h.length).map(x=>Object.fromEntries(h.map((k,i)=>[k,x[i]])));}
const [, , file, half = 'dev', show = ''] = process.argv;
const rows = parseCsv(readFileSync(file, 'utf8')).filter(r => (half === 'dev') === (parseInt(r.row_id[0], 16) < 8));
const s = { scam: 0, s40: 0, sAny: 0, safe: 0, g40: 0, gAny: 0 }; const fa = [];
for (const r of rows) { const res = analyzeLocally(r.text);
  if (r.label === 'scam') { s.scam++; s.s40 += res.risk_score >= 40; s.sAny += res.risk_score > 0; }
  else { s.safe++; s.g40 += res.risk_score >= 40; s.gAny += res.risk_score > 0; if (res.risk_score >= 25) fa.push(res.risk_score + ' ' + [...new Set(res.evidence.map(e => e.label))].join(' | ') + '\n     ' + r.text.slice(0, 170)); } }
const p = (a, b) => (100 * a / b).toFixed(1) + '%';
console.log(`${half}: scams 40+ ${p(s.s40, s.scam)}, scams any ${p(s.sAny, s.scam)} | genuine 40+ ${p(s.g40, s.safe)}, genuine any ${p(s.gAny, s.safe)}  (n=${s.scam}/${s.safe})`);
if (show) fa.slice(0, 20).forEach(x => console.log(' - ' + x));
