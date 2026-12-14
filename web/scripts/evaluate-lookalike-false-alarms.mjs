// Count how many popular domains the lookalike-domain check flags. Popular domains are
// mostly genuine sites, so every flag here is a likely false alarm to read by hand.
//
// Data: Majestic Million (Majestic-12 Ltd, CC BY 3.0), https://downloads.majestic.com/majestic_million.csv
// Usage: node scripts/evaluate-lookalike-false-alarms.mjs <majestic_million.csv> [top=10000] [out.json]
import { readFileSync, writeFileSync } from 'node:fs';
import { lookalikeDomain } from '../src/lib/lookalike-domain.mjs';

const [, , input, topArg = '10000', output] = process.argv;
if (!input) {
  console.error('usage: node scripts/evaluate-lookalike-false-alarms.mjs <majestic_million.csv> [top=10000] [out.json]');
  process.exit(2);
}
const top = Number(topArg);
const lines = readFileSync(input, 'utf8').split(/\r?\n/);
const header = lines[0].split(',');
const domainColumn = header.indexOf('Domain');
const domains = lines.slice(1, top + 1).map(line => line.split(',')[domainColumn]).filter(Boolean);
const flagged = [];
for (const [index, domain] of domains.entries()) {
  const found = lookalikeDomain(domain);
  if (found) flagged.push({ rank: index + 1, domain, brand: found.brand, imitates: found.imitates, kind: found.kind });
}
const report = {
  dataset: 'Majestic Million (CC BY 3.0), top ' + domains.length,
  checked: domains.length,
  flagged: flagged.length,
  rate: +(flagged.length / domains.length).toFixed(4),
  flagged_domains: flagged,
};
if (output) writeFileSync(output, JSON.stringify(report, null, 2) + '\n');
console.log(JSON.stringify(report, null, 2));
