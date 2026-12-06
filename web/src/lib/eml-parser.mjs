/** Bounded, client-local .eml parser for email security triage. */

const MAX_EML_CHARS = 256 * 1024;
const URL_RE = /https?:\/\/[^\s<>"')]+/gi;

function unfoldHeaders(rawHeaderBlock) {
  return rawHeaderBlock.replace(/\r?\n[ \t]+/g, ' ');
}

function extractAddressDomain(headerValue) {
  const match = String(headerValue || '').match(/@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/);
  return match ? match[1].toLowerCase() : '';
}

function parseAuthHeader(authHeader) {
  const lower = String(authHeader || '').toLowerCase();
  const pick = (mech) => {
    const m = lower.match(new RegExp(`\\b${mech}=(pass|fail|softfail|neutral|none|temperror|permerror)\\b`));
    return m ? m[1] : 'unknown';
  };
  return {
    spf: pick('spf'),
    dkim: pick('dkim'),
    dmarc: pick('dmarc'),
  };
}

export function parseEml(rawInput) {
  if (typeof rawInput !== 'string' || !rawInput.trim()) {
    return { ok: false, error: 'The .eml file is empty.' };
  }
  const clipped = rawInput.length > MAX_EML_CHARS ? rawInput.slice(0, MAX_EML_CHARS) : rawInput;
  const splitIdx = clipped.search(/\r?\n\r?\n/);
  const headerBlock = splitIdx >= 0 ? clipped.slice(0, splitIdx) : clipped;
  const bodyBlock = splitIdx >= 0 ? clipped.slice(splitIdx).replace(/^\r?\n\r?\n/, '') : '';

  const headers = new Map();
  for (const line of unfoldHeaders(headerBlock).split(/\r?\n/)) {
    const colon = line.indexOf(':');
    if (colon <= 0) continue;
    const name = line.slice(0, colon).trim().toLowerCase();
    const val = line.slice(colon + 1).trim();
    if (!headers.has(name)) headers.set(name, val);
  }

  const from = headers.get('from') || '';
  const replyTo = headers.get('reply-to') || '';
  const returnPath = headers.get('return-path') || '';
  const subject = headers.get('subject') || '';
  const date = headers.get('date') || '';
  const authResults = parseAuthHeader(headers.get('authentication-results') || '');

  const fromDomain = extractAddressDomain(from);
  const replyToDomain = extractAddressDomain(replyTo);
  const replyToMismatch = Boolean(fromDomain && replyToDomain && fromDomain !== replyToDomain);

  const plainBody = bodyBlock
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();

  const urls = [...new Set([...(subject + ' ' + plainBody).matchAll(URL_RE)].map(m => m[0]))].slice(0, 20);

  const cues = [];
  if (replyToMismatch) cues.push(`Reply-To domain (${replyToDomain}) differs from From domain (${fromDomain}).`);
  if (authResults.spf === 'fail' || authResults.spf === 'softfail') cues.push(`SPF reported ${authResults.spf}.`);
  if (authResults.dkim === 'fail') cues.push('DKIM signature failed.');
  if (authResults.dmarc === 'fail') cues.push('DMARC policy check failed.');

  return {
    ok: true,
    from,
    replyTo,
    returnPath,
    subject,
    date,
    fromDomain,
    replyToDomain,
    replyToMismatch,
    authResults,
    urls,
    cues,
    bodyText: (subject ? `Subject: ${subject}\n` : '') + plainBody.slice(0, 4000),
  };
}
