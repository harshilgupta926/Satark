import { readFileSync } from 'node:fs';
import { analyzeLocally } from '../src/lib/local-analysis.mjs';
function parseCsv(t){const rows=[];let f='',r=[],q=false;for(let i=0;i<t.length;i++){const c=t[i];if(q){if(c==='"'&&t[i+1]==='"'){f+='"';i++;}else if(c==='"')q=false;else f+=c;}else if(c==='"')q=true;else if(c===','){r.push(f);f='';}else if(c==='\n'){r.push(f.replace(/\r$/,''));rows.push(r);r=[];f='';}else f+=c;}if(f||r.length){r.push(f);rows.push(r);}const[h,...b]=rows;return b.filter(x=>x.length===h.length).map(x=>Object.fromEntries(h.map((k,i)=>[k,x[i]])));}
const rows = parseCsv(readFileSync(process.argv[2], 'utf8')).filter(r => parseInt(r.row_id[0], 16) < 8);
const by = {};
for (const r of rows) if (r.label === 'scam') { const res = analyzeLocally(r.text); (by[r.scam_type] ??= { n: 0, miss: [] }).n++; if (res.risk_score < 40) by[r.scam_type].miss.push(res.risk_score + ' [' + [...new Set(res.evidence.map(e => e.label.slice(0, 22)))].join('|') + '] ' + r.text.slice(0, 150)); }
for (const [t, v] of Object.entries(by)) { console.log(`\n## ${t}: ${v.miss.length}/${v.n} below 40`); v.miss.slice(0, 7).forEach(x => console.log(' - ' + x)); }
