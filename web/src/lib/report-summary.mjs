// Builds the plain-text "Report it" summary a victim can paste into the National
// Cyber Crime Reporting Portal. Runs only in the browser; nothing is sent anywhere.
// It carries only what the user pasted or scanned: no account, device or
// location data is added.

export const REPORT_LINKS = Object.freeze({
  // National Cyber Crime Reporting Portal (MHA, I4C). Helpline 1930 for money lost.
  cybercrime: 'https://cybercrime.gov.in/',
  helpline: '1930',
  // Sanchar Saathi "Chakshu": report suspected fraud calls, SMS and WhatsApp messages (DoT).
  chakshu: 'https://sancharsaathi.gov.in/sfc/',
});

const MAX_TEXT = 2000;
const MAX_ITEMS = 20;

const URL_PATTERN = /\b(?:https?:\/\/|www\.)[^\s<>"'`]+/gi;
// UPI ID: a handle with no dot (an email address always has a dotted domain).
const VPA_PATTERN = /(?<![\w.@-])[a-z0-9][a-z0-9._-]{1,254}@[a-z][a-z0-9]{1,63}(?![\w.@-])/gi;
// Indian phone numbers: optional +91 / 0 prefix, 10-digit mobiles, 1800/1860 toll-free.
const PHONE_PATTERN = /(?<![\d+])(?:(?:\+|00)91[\s-]?|0)?(?:[6-9]\d{4}[\s-]?\d{5}|1[89]00[\s-]?\d{3}[\s-]?\d{4}|[6-9]\d{9})(?!\d)/g;

function unique(items) {
  return [...new Set(items)].slice(0, MAX_ITEMS);
}

function trimUrl(url) {
  return url.replace(/[).,;:!?\]}'"]+$/, '');
}

/** Links, phone numbers and UPI IDs that appear in the text, in order, deduplicated. */
export function extractIndicators(text) {
  const source = String(text ?? '');
  const links = unique((source.match(URL_PATTERN) ?? []).map(trimUrl));
  const withoutLinks = source.replace(URL_PATTERN, ' ');
  const upiIds = unique((withoutLinks.match(VPA_PATTERN) ?? []).map(id => id.toLowerCase()));
  const phones = unique((withoutLinks.match(PHONE_PATTERN) ?? []).map(number => number.replace(/[\s-]/g, '')));
  return { links, phones, upiIds };
}

function formatTime(date) {
  const pad = value => String(value).padStart(2, '0');
  const offset = -date.getTimezoneOffset();
  const sign = offset >= 0 ? '+' : '-';
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())} ` +
    `(UTC${sign}${pad(Math.floor(Math.abs(offset) / 60))}:${pad(Math.abs(offset) % 60)})`;
}

function section(lines, title, items) {
  if (!items.length) return;
  lines.push('', title + ':');
  for (const item of items) lines.push('- ' + item);
}

/**
 * kind: 'message' (pasted SMS, WhatsApp, email or link) or 'qr' (scanned QR code).
 * content: exactly what the user pasted or what the QR contained.
 * verdict: the result label, e.g. 'Scam' or 'Phishing'.
 * signs: short warning-sign titles shown on the result.
 * upi: optional { address, name, amount, note } decoded from a UPI QR.
 * checkedAt: Date of the check (defaults to now).
 */
export function buildReportSummary({ kind = 'message', content = '', verdict = '', signs = [], upi = null, checkedAt = new Date() } = {}) {
  const text = String(content ?? '').trim();
  const indicators = extractIndicators(text);
  if (upi?.address && !indicators.upiIds.includes(upi.address.toLowerCase())) indicators.upiIds.unshift(upi.address.toLowerCase());

  const lines = ['Suspected cyber fraud: summary for cybercrime.gov.in'];
  lines.push('', 'What I received: ' + (kind === 'qr' ? 'a QR code asking for a UPI payment' : 'a suspicious message or link'));
  lines.push('When I received it: [add date and time]');
  lines.push('Checked with SATARK: ' + formatTime(checkedAt instanceof Date ? checkedAt : new Date(checkedAt)));
  if (verdict) lines.push('SATARK result: ' + verdict);

  if (upi) {
    const details = [];
    if (upi.address) details.push('UPI ID: ' + upi.address);
    if (upi.name) details.push('Payee name shown: ' + upi.name);
    if (upi.amount) details.push('Amount asked: ' + upi.amount);
    if (upi.note) details.push('Note: ' + upi.note);
    section(lines, 'Payment details in the QR', details);
  }
  section(lines, 'Links found', indicators.links);
  section(lines, 'Phone numbers found', indicators.phones);
  section(lines, 'UPI IDs found', upi ? indicators.upiIds.filter(id => id !== upi.address?.toLowerCase()) : indicators.upiIds);
  section(lines, 'Warning signs', unique(signs.map(sign => String(sign).trim()).filter(Boolean)));

  if (text) {
    const clipped = text.length > MAX_TEXT ? text.slice(0, MAX_TEXT) + ' […]' : text;
    lines.push('', kind === 'qr' ? 'QR content:' : 'Message as received:', clipped);
  }
  lines.push('', 'Money lost? Call 1930 at once.');
  return lines.join('\n');
}

/** Show "Report it" for these result labels only. */
export function shouldOfferReport(category) {
  return /^(scam|phishing)$/i.test(String(category ?? '').trim());
}
