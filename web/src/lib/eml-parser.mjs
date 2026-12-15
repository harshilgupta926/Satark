/** Bounded, client-local multipart MIME .eml parser for email security triage. */

import { addressDomain, analyzeHeaderSet, listHeaders } from './email-headers.mjs';

const MAX_EML_CHARS = 512 * 1024;
const MAX_MIME_DEPTH = 4;
const MAX_ATTACHMENT_BYTES = 2 * 1024 * 1024;
const MAX_MIME_PARTS = 200;
const URL_RE = /https?:\/\/[^\s<>"')]+/gi;
const RISKY_EXT_RE = /\.(exe|dll|bat|cmd|ps1|vbs|js|jse|hta|iso|img|lnk|scr|msi|docm|xlsm|pptm|apk)$/i;

export function isRiskyAttachmentName(name) {
  const text = String(name || '');
  // A right-to-left override makes "invoice\u202Efdp.exe" display as "invoiceexe.pdf".
  return RISKY_EXT_RE.test(text) || /[\u202A-\u202E\u2066-\u2069]/.test(text);
}

export function riskyAttachmentCue(names) {
  return `Attachment extension cue (not a malware verdict): ${names.join(', ')}.`;
}

export async function sha256Hex(bytes) {
  const digest = await globalThis.crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest)).map(b => b.toString(16).padStart(2, '0')).join('');
}

function unfoldHeaders(rawHeaderBlock) {
  return rawHeaderBlock.replace(/\r?\n[ \t]+/g, ' ');
}

function parseHeaders(rawHeaderBlock) {
  const headers = new Map();
  for (const line of unfoldHeaders(rawHeaderBlock).split(/\r?\n/)) {
    const colon = line.indexOf(':');
    if (colon <= 0) continue;
    const name = line.slice(0, colon).trim().toLowerCase();
    const val = line.slice(colon + 1).trim();
    if (!headers.has(name)) headers.set(name, val);
  }
  return headers;
}

function extractParam(headerVal, paramName) {
  const re = new RegExp(`${paramName}\\*?=(?:"([^"]+)"|([^;\\r\\n]+))`, 'i');
  const m = String(headerVal || '').match(re);
  return m ? (m[1] || m[2] || '').trim() : '';
}

// The real address is the one inside <...>. Taking the first "@" anywhere would let a display name such as
// "alerts@bank.example" <x@attacker.test> pass for the sender's domain and hide Reply-To / Return-Path mismatches.
function extractAddressDomain(headerValue) {
  return addressDomain(headerValue);
}

function extractDisplayNameSpoof(fromHeader) {
  const raw = String(fromHeader || '').trim();
  const angleIdx = raw.indexOf('<');
  if (angleIdx <= 0) return null;
  const displayPart = raw.slice(0, angleIdx).replace(/["']/g, '').trim();
  const addrPart = raw.slice(angleIdx + 1);
  const displayDomain = extractAddressDomain(displayPart);
  const actualDomain = extractAddressDomain(addrPart);
  if (displayDomain && actualDomain && displayDomain !== actualDomain) {
    return { displayDomain, actualDomain };
  }
  return null;
}

// Worst result wins when a mechanism appears more than once (several DKIM signatures, several
// Authentication-Results headers): one "pass" must not hide a "fail".
const AUTH_RANK = ['fail', 'softfail', 'permerror', 'temperror', 'none', 'neutral', 'pass'];
function parseAuthHeader(authHeader) {
  const values = Array.isArray(authHeader) ? authHeader : [authHeader];
  const lower = values.map(v => String(v || '').toLowerCase()).join(' ; ');
  const pick = (mech) => {
    let best = 'unknown';
    for (const m of lower.matchAll(new RegExp(`(?<![a-z0-9._-])${mech}=(pass|fail|softfail|neutral|none|temperror|permerror)(?![a-z0-9])`, 'g'))) {
      if (best === 'unknown' || AUTH_RANK.indexOf(m[1]) < AUTH_RANK.indexOf(best)) best = m[1];
    }
    return best;
  };
  return { spf: pick('spf'), dkim: pick('dkim'), dmarc: pick('dmarc') };
}

/** Decode RFC 2047 encoded words (=?UTF-8?B?...?=) so a hidden display-name domain is visible. */
function decodeEncodedWords(text) {
  return String(text || '').replace(/=\?([\w-]{1,40})\?([bq])\?([^?]{0,998})\?=/gi, (whole, charset, enc, data) => {
    try {
      const bytes = enc.toLowerCase() === 'b'
        ? decodeBase64Bytes(data)
        : decodeQuotedPrintable(data.replace(/_/g, ' '));
      return new TextDecoder(/^(utf-?8|us-ascii|iso-8859-1)$/i.test(charset) ? charset : 'utf-8', { fatal: false }).decode(bytes);
    } catch { return whole; }
  });
}

function decodeQuotedPrintable(text) {
  const cleaned = text.replace(/=\r?\n/g, '');
  const bytes = [];
  for (let i = 0; i < cleaned.length; i++) {
    if (cleaned[i] === '=' && /^[0-9A-Fa-f]{2}$/.test(cleaned.slice(i + 1, i + 3))) {
      bytes.push(parseInt(cleaned.slice(i + 1, i + 3), 16));
      i += 2;
    } else {
      bytes.push(cleaned.charCodeAt(i) & 0xff);
    }
  }
  return new Uint8Array(bytes);
}

function decodeBase64Bytes(text) {
  const b64 = text.replace(/\s+/g, '').slice(0, MAX_ATTACHMENT_BYTES * 2);
  try {
    if (typeof Buffer !== 'undefined') {
      return new Uint8Array(Buffer.from(b64, 'base64'));
    }
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return new Uint8Array(0);
  }
}

function decodeBodyBytes(rawBody, transferEncoding) {
  const enc = String(transferEncoding || '').toLowerCase().trim();
  if (enc === 'base64') return decodeBase64Bytes(rawBody);
  if (enc === 'quoted-printable') return decodeQuotedPrintable(rawBody);
  return new TextEncoder().encode(rawBody);
}

function walkMimePart(rawPart, depth, state) {
  if (depth > MAX_MIME_DEPTH || state.parts >= MAX_MIME_PARTS) return;
  state.parts++;
  const splitIdx = rawPart.search(/\r?\n\r?\n/);
  const headerBlock = splitIdx >= 0 ? rawPart.slice(0, splitIdx) : rawPart;
  const bodyBlock = splitIdx >= 0 ? rawPart.slice(splitIdx).replace(/^\r?\n\r?\n/, '') : '';
  const headers = parseHeaders(headerBlock);
  const rawContentType = headers.get('content-type') || 'text/plain';
  const contentType = rawContentType.toLowerCase();
  const rawDisposition = headers.get('content-disposition') || '';
  const disposition = rawDisposition.toLowerCase();
  const encoding = headers.get('content-transfer-encoding') || '';

  const boundary = extractParam(rawContentType, 'boundary');
  if (contentType.includes('multipart/') && boundary) {
    const escaped = boundary.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const chunks = bodyBlock.split(new RegExp(`--${escaped}(?:--)?\\r?\\n?`));
    for (const chunk of chunks.slice(1, 32)) {
      if (!chunk.trim() || chunk.trim() === '--') continue;
      walkMimePart(chunk, depth + 1, state);
    }
    return;
  }

  const filename = extractParam(rawDisposition, 'filename') || extractParam(rawContentType, 'name');
  if (disposition.includes('attachment') || filename) {
    const rawBytes = decodeBodyBytes(bodyBlock, encoding);
    const name = (filename || 'attachment.bin').replace(/[^\w.\- ]+/g, '_').slice(0, 160);
    if (state.attachments.length < 20) {
      state.attachments.push({
        filename: name,
        contentType: contentType.split(';')[0].trim(),
        sizeBytes: rawBytes.byteLength,
        riskyExtension: isRiskyAttachmentName(name) || isRiskyAttachmentName(filename),
        bytes: rawBytes,
      });
    }
    return;
  }

  const decodedText = new TextDecoder('utf-8', { fatal: false }).decode(decodeBodyBytes(bodyBlock, encoding));
  if (contentType.includes('text/html')) {
    state.htmlBodies.push(decodedText);
  } else {
    state.textBodies.push(decodedText);
  }
}

export function parseEml(rawInput) {
  if (typeof rawInput !== 'string' || !rawInput.trim()) {
    return { ok: false, error: 'The .eml file is empty.' };
  }
  const clipped = rawInput.length > MAX_EML_CHARS ? rawInput.slice(0, MAX_EML_CHARS) : rawInput;
  const splitIdx = clipped.search(/\r?\n\r?\n/);
  const headerBlock = splitIdx >= 0 ? clipped.slice(0, splitIdx) : clipped;
  const headers = parseHeaders(headerBlock);
  const allHeaders = listHeaders(headerBlock);

  const from = decodeEncodedWords(headers.get('from') || '');
  const replyTo = headers.get('reply-to') || '';
  const returnPath = headers.get('return-path') || '';
  const subject = decodeEncodedWords(headers.get('subject') || '');
  const date = headers.get('date') || '';
  const authResults = parseAuthHeader(allHeaders.filter(([n]) => n === 'authentication-results').map(([, v]) => v));
  const headerChecks = analyzeHeaderSet(allHeaders);

  const fromDomain = extractAddressDomain(from);
  const replyToDomain = extractAddressDomain(replyTo);
  const returnPathDomain = extractAddressDomain(returnPath);
  const replyToMismatch = Boolean(fromDomain && replyToDomain && fromDomain !== replyToDomain);
  const returnPathMismatch = Boolean(fromDomain && returnPathDomain && fromDomain !== returnPathDomain);
  const displaySpoof = extractDisplayNameSpoof(from);

  const mimeState = { textBodies: [], htmlBodies: [], attachments: [], parts: 0 };
  walkMimePart(clipped, 0, mimeState);

  const combinedHtml = mimeState.htmlBodies.join('\n')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<[^>]+>/g, ' ');
  const combinedText = (mimeState.textBodies.join('\n') + '\n' + combinedHtml).replace(/\s+/g, ' ').trim();
  const urls = [...new Set([...(subject + ' ' + combinedText + ' ' + mimeState.htmlBodies.join(' ')).matchAll(URL_RE)].map(m => m[0]))].slice(0, 20);

  const cues = [];
  if (displaySpoof) cues.push(`Display name embeds domain (${displaySpoof.displayDomain}) that differs from sender (${displaySpoof.actualDomain}).`);
  if (replyToMismatch) cues.push(`Reply-To domain (${replyToDomain}) differs from From domain (${fromDomain}).`);
  if (returnPathMismatch) cues.push(`Return-Path domain (${returnPathDomain}) differs from From domain (${fromDomain}).`);
  if (authResults.spf === 'fail' || authResults.spf === 'softfail') cues.push(`Parsed Authentication-Results header reports SPF=${authResults.spf}.`);
  if (authResults.dkim === 'fail') cues.push('Parsed Authentication-Results header reports DKIM=fail.');
  if (authResults.dmarc === 'fail') cues.push('Parsed Authentication-Results header reports DMARC=fail.');
  const riskyAttachments = mimeState.attachments.filter(a => a.riskyExtension);
  if (riskyAttachments.length) {
    cues.push(riskyAttachmentCue(riskyAttachments.map(a => a.filename)));
  }
  for (const item of headerChecks.findings) cues.push(`${item.label} (${item.evidence}).`);

  return {
    ok: true,
    from,
    replyTo,
    returnPath,
    subject,
    date,
    fromDomain,
    replyToDomain,
    returnPathDomain,
    replyToMismatch,
    returnPathMismatch,
    displaySpoof,
    authResults,
    headerChecks,
    authBoundaryNote: 'Parsed Authentication-Results headers are self-reported by the receiving relay and are not independently verified by SATARK.',
    attachments: mimeState.attachments.map(({ bytes: _bytes, ...meta }) => meta),
    _attachmentBytes: mimeState.attachments.map(a => a.bytes),
    urls,
    cues,
    bodyText: (subject ? `Subject: ${subject}\n` : '') + combinedText.slice(0, 4000),
  };
}

export async function parseEmlWithHashes(rawInput) {
  const parsed = parseEml(rawInput);
  if (!parsed.ok) return parsed;
  const rawList = parsed._attachmentBytes || [];
  const hashedAttachments = await Promise.all(parsed.attachments.map(async (att, i) => {
    const bytes = rawList[i] || new Uint8Array(0);
    return { ...att, sha256: await sha256Hex(bytes) };
  }));
  const { _attachmentBytes: _unused, ...clean } = parsed;
  return { ...clean, attachments: hashedAttachments };
}
