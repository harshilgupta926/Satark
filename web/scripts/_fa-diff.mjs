import { readFileSync } from 'node:fs';
const [, , file] = process.argv;
const { analyzeLocally } = await import('../src/lib/local-analysis.mjs');
function parseCsv(t){const rows=[];let f='',r=[],q=false;for(let i=0;i<t.length;i++){const c=t[i];if(q){if(c==='"'&&t[i+1]==='"'){f+='"';i++;}else if(c==='"')q=false;else f+=c;}else if(c==='"')q=true;else if(c===','){r.push(f);f='';}else if(c==='\n'){r.push(f.replace(/\r$/,''));rows.push(r);r=[];f='';}else f+=c;}if(f||r.length){r.push(f);rows.push(r);}const[h,...b]=rows;return b.filter(x=>x.length===h.length).map(x=>Object.fromEntries(h.map((k,i)=>[k,x[i]])));}
for (const r of parseCsv(readFileSync(file,'utf8'))) if (r.label!=='scam' && parseInt(r.row_id[0],16)>=8) { const res=analyzeLocally(r.text); if (res.risk_score>=40) console.log(res.risk_score, JSON.stringify(res.deterministic_signals), '\n   ', r.topic, '|', r.text.slice(0,200)); }
