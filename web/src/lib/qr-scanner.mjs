import jsQR from 'jsqr';
import { inspectUrl } from './url-inspection.mjs';
import { claimedIdentity, inspectUpi } from './upi.mjs';

// QR codes hold at most 2,953 bytes, so this keeps every real payload whole.
const MAX_PAYLOAD_CHARS = 4096;
const DEFAULT_SCAN_BUDGET_MS = 4000;

// ---------------------------------------------------------------------------------------------
// Scanning

function luminanceRange(pixels, width, x0, y0, w, h) {
  // Sampled 2nd and 98th percentile of luminance inside the region.
  const hist = new Uint32Array(256);
  const step = Math.max(1, Math.floor(Math.sqrt((w * h) / 40_000)));
  let n = 0;
  for (let y = y0; y < y0 + h; y += step) {
    for (let x = x0; x < x0 + w; x += step) {
      const i = (y * width + x) * 4;
      hist[(pixels[i] * 77 + pixels[i + 1] * 150 + pixels[i + 2] * 29) >> 8]++;
      n++;
    }
  }
  let lo = 0, hi = 255, acc = 0;
  for (let v = 0; v < 256; v++) { acc += hist[v]; if (acc >= n * 0.02) { lo = v; break; } }
  acc = 0;
  for (let v = 255; v >= 0; v--) { acc += hist[v]; if (acc >= n * 0.02) { hi = v; break; } }
  return [lo, hi];
}

/** Copy a region out as RGBA, optionally stretching its luminance to the full 0–255 range. */
function region(pixels, width, x0, y0, w, h, stretch) {
  const out = new Uint8ClampedArray(w * h * 4);
  let lo = 0, scale = 1;
  if (stretch) {
    const [a, b] = luminanceRange(pixels, width, x0, y0, w, h);
    lo = a;
    scale = 255 / Math.max(8, b - a);
  }
  for (let y = 0; y < h; y++) {
    const src = ((y0 + y) * width + x0) * 4;
    const dst = y * w * 4;
    if (!stretch) { out.set(pixels.subarray(src, src + w * 4), dst); continue; }
    for (let x = 0; x < w; x++) {
      const i = src + x * 4;
      const v = ((pixels[i] * 77 + pixels[i + 1] * 150 + pixels[i + 2] * 29) >> 8);
      const s = (v - lo) * scale;
      const o = dst + x * 4;
      out[o] = out[o + 1] = out[o + 2] = s;
      out[o + 3] = 255;
    }
  }
  return out;
}

function lowContrast(pixels, width, x0, y0, w, h) {
  const [lo, hi] = luminanceRange(pixels, width, x0, y0, w, h);
  return hi - lo < 160;
}

/** Overlapping tiles: an n×n grid where each tile is 1/n of the side plus half a step of overlap. */
function tiles(width, height, n) {
  const out = [];
  const tw = Math.min(width, Math.ceil((width / n) * 1.5));
  const th = Math.min(height, Math.ceil((height / n) * 1.5));
  const stepX = n > 1 ? (width - tw) / (n - 1) : 0;
  const stepY = n > 1 ? (height - th) / (n - 1) : 0;
  for (let r = 0; r < n; r++) {
    for (let c = 0; c < n; c++) out.push([Math.round(c * stepX), Math.round(r * stepY), tw, th]);
  }
  return out;
}

/**
 * Detect up to `maxCodes` QR codes in an RGBA buffer. Each found code is masked out and the
 * image scanned again; when a full-image pass stops finding codes (several codes side by side
 * confuse the decoder), overlapping tiles are scanned, and low-contrast regions are scanned again
 * with their brightness stretched. Normal and inverted (light-on-dark) codes are both tried.
 * Work stops after `options.budgetMs` (default 4 s).
 * Returns normalized payloads, bounding boxes, URL/scheme risk summaries and a payload analysis.
 */
export function scanAllQrCodes(pixels, width, height, maxCodes = 4, options = {}) {
  if (!pixels || !width || !height || pixels.length < width * height * 4) return [];
  const deadline = Date.now() + (options.budgetMs ?? DEFAULT_SCAN_BUDGET_MS);
  const working = new Uint8ClampedArray(pixels);
  const found = [];
  const seen = new Set();

  const mask = (bounds) => {
    for (let y = bounds.y; y <= bounds.y + bounds.height && y < height; y++) {
      working.fill(128, (y * width + bounds.x) * 4, (y * width + Math.min(width - 1, bounds.x + bounds.width) + 1) * 4);
    }
  };

  // Scan one region repeatedly until it yields nothing new. Returns the number of codes found.
  const scanRegion = (x0, y0, w, h, stretch) => {
    let hits = 0;
    while (found.length < maxCodes && Date.now() < deadline) {
      if (w < 21 || h < 21) break;
      const data = x0 === 0 && y0 === 0 && w === width && h === height && !stretch ? working : region(working, width, x0, y0, w, h, stretch);
      let qr = null;
      try { qr = jsQR(data, w, h, { inversionAttempts: 'attemptBoth' }); } catch { qr = null; }
      if (!qr || typeof qr.data !== 'string') break;
      const payload = qr.data.slice(0, MAX_PAYLOAD_CHARS);
      const loc = qr.location;
      let bounds = null;
      if (loc && loc.topLeftCorner && loc.bottomRightCorner) {
        const xs = [loc.topLeftCorner.x, loc.topRightCorner.x, loc.bottomLeftCorner.x, loc.bottomRightCorner.x].map(v => v + x0);
        const ys = [loc.topLeftCorner.y, loc.topRightCorner.y, loc.bottomLeftCorner.y, loc.bottomRightCorner.y].map(v => v + y0);
        const xMin = Math.max(0, Math.floor(Math.min(...xs)) - 4);
        const yMin = Math.max(0, Math.floor(Math.min(...ys)) - 4);
        const xMax = Math.min(width - 1, Math.ceil(Math.max(...xs)) + 4);
        const yMax = Math.min(height - 1, Math.ceil(Math.max(...ys)) + 4);
        bounds = { x: xMin, y: yMin, width: Math.max(1, xMax - xMin), height: Math.max(1, yMax - yMin) };
      }
      const key = `${payload}@${bounds ? `${Math.round(bounds.x / 16)},${Math.round(bounds.y / 16)}` : found.length}`;
      if (!seen.has(key) && payload) {
        seen.add(key);
        found.push(describe(payload, bounds));
        hits++;
      }
      if (!bounds) break; // cannot mask it, so another pass would find the same code
      mask(bounds);
    }
    return hits;
  };

  const scanWithStretch = (x, y, w, h) => {
    if (scanRegion(x, y, w, h, false) === 0 && found.length < maxCodes && lowContrast(working, width, x, y, w, h)) scanRegion(x, y, w, h, true);
  };
  scanWithStretch(0, 0, width, height);
  // Codes separated by blank space (a poster or sheet with several codes): cut the image along
  // empty rows and columns and scan each block on its own.
  if (found.length < maxCodes && Date.now() < deadline) {
    const blocks = xyCut(working, width, height);
    if (blocks.length > 1) for (const [x, y, w, h] of blocks) {
      if (found.length >= maxCodes || Date.now() >= deadline) break;
      scanWithStretch(x, y, w, h);
    }
  }
  for (const n of [2, 3, 4]) {
    if (found.length >= maxCodes || Date.now() >= deadline) break;
    if (width / n < 60 && height / n < 60) break;
    for (const [x, y, w, h] of tiles(width, height, n)) {
      if (found.length >= maxCodes || Date.now() >= deadline) break;
      scanWithStretch(x, y, w, h);
    }
  }
  return found;
}

/** Edge counts per row and column of a region (luminance steps of 40 or more), sampled. */
function edgeProfile(pixels, width, x0, y0, w, h, horizontal) {
  const len = horizontal ? w : h;
  const other = horizontal ? h : w;
  const step = Math.max(1, Math.floor(other / 300));
  const out = new Uint32Array(len);
  const lum = (x, y) => { const i = (y * width + x) * 4; return (pixels[i] * 77 + pixels[i + 1] * 150 + pixels[i + 2] * 29) >> 8; };
  for (let k = 0; k < other; k += step) {
    for (let p = 1; p < len; p++) {
      const a = horizontal ? lum(x0 + p - 1, y0 + k) : lum(x0 + k, y0 + p - 1);
      const b = horizontal ? lum(x0 + p, y0 + k) : lum(x0 + k, y0 + p);
      if (Math.abs(a - b) >= 40) { out[p]++; out[p - 1]++; }
    }
  }
  return out;
}

/** Split [0, len) at runs of (nearly) edge-free positions at least `gap` long; keeps segments of 21+ px. */
function splitProfile(profile, gap) {
  const segments = [];
  let start = -1;
  let empty = 0;
  for (let p = 0; p <= profile.length; p++) {
    const blank = p === profile.length || profile[p] === 0;
    if (!blank) {
      if (start < 0) start = p;
      empty = 0;
    } else if (start >= 0) {
      empty++;
      if (empty >= gap || p === profile.length) {
        const end = p - empty + 1;
        if (end - start >= 21) segments.push([start, end]);
        start = -1;
        empty = 0;
      }
    }
  }
  return segments;
}

/** Recursive XY-cut of a region into blocks separated by blank bands; at most 16 blocks. */
function xyCut(pixels, width, height) {
  const blocks = [];
  const pad = 6;
  const visit = (x, y, w, h, depth) => {
    if (blocks.length >= 16) return;
    for (const horizontal of [true, false]) {
      const parts = splitProfile(edgeProfile(pixels, width, x, y, w, h, horizontal), 6);
      if (parts.length > 1 && depth < 4) {
        for (const [a, b] of parts) {
          if (horizontal) visit(x + a, y, b - a, h, depth + 1);
          else visit(x, y + a, w, b - a, depth + 1);
        }
        return;
      }
    }
    const x0 = Math.max(0, x - pad);
    const y0 = Math.max(0, y - pad);
    blocks.push([x0, y0, Math.min(width, x + w + pad) - x0, Math.min(height, y + h + pad) - y0]);
  };
  visit(0, 0, width, height, 0);
  return blocks;
}

function describe(payload, bounds) {
  const analysis = analyzeQrPayload(payload);
  let urlInspection = null;
  let schemeRisk = null;
  if (/^[a-z][a-z0-9+.-]*:/i.test(payload)) {
    const scheme = payload.split(':', 1)[0].toLowerCase();
    if (DANGEROUS_SCHEMES.has(scheme)) {
      schemeRisk = `Dangerous or local-only URI scheme (${scheme}:)`;
    } else if (scheme === 'http' || scheme === 'https') {
      const info = inspectUrl(payload);
      if (info.ok) urlInspection = info;
    }
  }
  const top = analysis.warnings.find(w => w.severity === 'high');
  return {
    payload,
    bounds,
    urlInspection,
    schemeRisk,
    urlSummary: urlInspection ? `${urlInspection.hostname} — ${urlInspection.summary}` : schemeRisk ?? (top ? `${analysis.label}: ${top.title}` : null),
    analysis,
  };
}

// ---------------------------------------------------------------------------------------------
// Payload analysis

const DANGEROUS_SCHEMES = new Set(['javascript', 'data', 'vbscript', 'file', 'blob', 'about', 'content', 'jar']);

// Link shorteners and redirect services: the real destination is hidden until the link is opened.
export const SHORTENER_HOSTS = new Set([
  'bit.ly', 'bitly.com', 'tinyurl.com', 't.co', 'is.gd', 'v.gd', 'ow.ly', 'cutt.ly', 'rb.gy', 'rebrand.ly', 'tiny.cc',
  'shorturl.at', 'shorturl.asia', 't.ly', 'tiny.one', 'buff.ly', 'goo.gl', 'g.co', 'qrco.de', 'qr.codes', 'qrs.ly',
  'bl.ink', 'short.io', 'shorte.st', 'adf.ly', 'lnkd.in', 'surl.li', 'urlz.fr', 'clck.ru', 'u.to', 'x.gd', 'b.link',
  'linktr.ee', 'shrtco.de', '1url.com', 'trib.al', 'soo.gd', 's.id', 'hyperurl.co', 'qr.net', 'qrfy.io', 'me-qr.com',
  'l.ead.me', 'linkin.bio', 'bit.do', 'mcaf.ee', 'tr.im', 'dub.sh', 'dub.co', 'spoo.me', 'urlshortener.in', 'inshorturl.com',
]);

// Android/iOS app schemes that open a payment screen with the same fields as upi://pay.
const UPI_APP_SCHEMES = /^(?:tez|gpay|phonepe|paytmmp|paytm|bhim|amazonpay|credpay|mobikwik|whatsapp-upi):\/\/(?:upi\/)?(pay|collect|mandate)\b/i;

// USSD codes that change call forwarding: used in "dial this code" and QR call-forwarding scams.
const FORWARDING_USSD = /^(?:\*\*?|\*#|##)(?:21|61|62|67|002|004|401|403)\*/;

function warn(severity, id, title, detail) {
  return { id, severity, title, detail };
}

function hostOf(url) {
  try { return new URL(url).hostname.toLowerCase().replace(/^www\./, ''); } catch { return ''; }
}

function urlWarnings(url) {
  const warnings = [];
  const info = inspectUrl(url);
  if (!info.ok) return { info: null, warnings: [warn('caution', 'unreadable-url', 'Link could not be read', info.error)] };
  const host = hostOf(url);
  if (SHORTENER_HOSTS.has(host) || SHORTENER_HOSTS.has(info.hostname.toLowerCase())) {
    warnings.push(warn('caution', 'shortened-url', 'Shortened link hides where it goes',
      `${host} is a link shortener or QR redirect service. The real destination only appears after the link opens.`));
  }
  if (/\.(?:apk|xapk|apks|aab|exe|msi|scr|bat|cmd|ps1|vbs|jar|dmg|pkg|deb|rpm)(?:$|[?#])/i.test(new URL(info.normalized).pathname)) {
    warnings.push(warn('high', 'app-download', 'Link downloads an app or program',
      'Scam QR codes often install a fake bank or KYC app that reads your SMS and OTPs. Install apps only from the Play Store or App Store.'));
  }
  for (const finding of info.findings) {
    if (finding.severity === 'info') continue;
    warnings.push(warn(finding.severity === 'high' ? 'high' : 'caution', 'url-' + finding.title.toLowerCase().replace(/[^a-z0-9]+/g, '-').slice(0, 40), finding.title, finding.detail));
  }
  return { info, warnings };
}

// Wi-Fi QR: WIFI:T:WPA;S:name;P:password;H:true;; (ZXing format; \ escapes ; , : and \).
function parseWifi(text) {
  const body = text.replace(/^wifi:/i, '');
  const fields = {};
  let key = '';
  let value = '';
  let inKey = true;
  for (let i = 0; i < body.length; i++) {
    const ch = body[i];
    if (ch === '\\' && i + 1 < body.length) { (inKey ? (key += body[++i]) : (value += body[++i])); continue; }
    if (inKey && ch === ':') { inKey = false; continue; }
    if (!inKey && ch === ';') { if (key) fields[key.toUpperCase()] ??= value; key = ''; value = ''; inKey = true; continue; }
    if (inKey) key += ch; else value += ch;
  }
  if (key && !inKey) fields[key.toUpperCase()] ??= value;
  return fields;
}

// vCard (BEGIN:VCARD) or MECARD:N:..;TEL:..;; contact cards.
function parseContact(text) {
  const out = { names: [], phones: [], emails: [], urls: [], orgs: [] };
  if (/^mecard:/i.test(text)) {
    for (const part of text.slice(7).split(/(?<!\\);/)) {
      const m = /^([A-Z-]+):(.*)$/is.exec(part.trim());
      if (!m) continue;
      const [, name, value] = m;
      const list = { N: out.names, TEL: out.phones, EMAIL: out.emails, URL: out.urls, ORG: out.orgs }[name.toUpperCase()];
      if (list && value) list.push(value.replace(/\\(.)/g, '$1').slice(0, 300));
    }
    return out;
  }
  const unfolded = text.replace(/\r?\n[ \t]/g, '');
  for (const line of unfolded.split(/\r?\n/)) {
    const m = /^(?:item\d+\.)?([A-Z-]+)(?:;[^:]*)?:(.*)$/i.exec(line.trim());
    if (!m) continue;
    const key = m[1].toUpperCase();
    const value = m[2].trim().slice(0, 300);
    if (!value) continue;
    if (key === 'FN' || key === 'N') out.names.push(value.replace(/;+/g, ' ').trim());
    else if (key === 'TEL') out.phones.push(value.replace(/^tel:/i, ''));
    else if (key === 'EMAIL') out.emails.push(value);
    else if (key === 'URL') out.urls.push(value);
    else if (key === 'ORG') out.orgs.push(value.replace(/;+/g, ' ').trim());
  }
  return out;
}

function phoneWarnings(number, how) {
  const warnings = [];
  const value = String(number || '').replace(/[\s()-]/g, '');
  if (/[*#]/.test(value)) {
    const forwarding = FORWARDING_USSD.test(value.replace(/%23/g, '#'));
    warnings.push(warn('high', forwarding ? 'call-forwarding-code' : 'ussd-code',
      forwarding ? 'Dials a code that forwards your calls' : 'Dials a USSD code, not a phone number',
      forwarding
        ? 'Codes like *401*, **21* and **61* send your calls, including bank OTP calls, to someone else. Do not dial it.'
        : 'Codes with * and # can change phone or SIM settings. Do not dial a code you did not look up yourself.'));
  } else if (/^\+/.test(value) && !/^\+91/.test(value)) {
    warnings.push(warn('caution', 'international-number', `${how} an international number`, `${value} is outside India. Calls or messages to it can cost money.`));
  } else if (/^(?:\+91)?140\d{7}$/.test(value)) {
    warnings.push(warn('caution', 'telemarketing-number', 'Number belongs to a telemarketing series', '140-series numbers are for registered telemarketers, not banks or government offices.'));
  }
  return warnings;
}

/** Parse a Bharat QR / EMVCo merchant-presented QR (TLV: two-digit id, two-digit length). */
export function parseEmvQr(text) {
  const fields = new Map();
  let i = 0;
  while (i + 4 <= text.length && fields.size < 100) {
    const id = text.slice(i, i + 2);
    const len = Number(text.slice(i + 2, i + 4));
    if (!/^\d{2}$/.test(id) || !Number.isInteger(len) || i + 4 + len > text.length) return null;
    fields.set(id, text.slice(i + 4, i + 4 + len));
    i += 4 + len;
  }
  if (i !== text.length || fields.get('00') !== '01') return null;
  let vpa = '';
  for (let tag = 26; tag <= 51 && !vpa; tag++) {
    const template = fields.get(String(tag));
    if (!template) continue;
    let j = 0;
    while (j + 4 <= template.length) {
      const len = Number(template.slice(j + 2, j + 4));
      if (!Number.isInteger(len)) break;
      const value = template.slice(j + 4, j + 4 + len);
      if (/^[a-z0-9._-]+@[a-z][a-z0-9.-]+$/i.test(value)) { vpa = value; break; }
      j += 4 + len;
    }
  }
  return {
    vpa,
    merchantName: fields.get('59') || '',
    city: fields.get('60') || '',
    amount: fields.get('54') || '',
    currency: fields.get('53') || '',
    mcc: fields.get('52') || '',
  };
}

function upiResult(uri, label, extraWarnings = []) {
  const upi = inspectUpi(uri);
  const warnings = [...extraWarnings, ...upi.warnings.map(w => ({ ...w }))];
  return { kind: 'upi', label, upi, details: { payee: upi.parsed.vpa?.address || upi.parsed.fields.pa || '', name: upi.parsed.fields.pn || '' }, warnings };
}

/**
 * Describe what a decoded QR payload does and list warning signs, most serious first.
 * Returns { kind, label, details, warnings: [{ id, severity: 'high' | 'caution', title, detail }], url?, upi? }.
 * Nothing is opened or fetched.
 */
export function analyzeQrPayload(input) {
  const text = String(input ?? '').slice(0, MAX_PAYLOAD_CHARS).trim();
  const sort = (result) => {
    const rank = { high: 0, caution: 1 };
    result.warnings.sort((a, b) => rank[a.severity] - rank[b.severity]);
    return result;
  };
  if (!text) return { kind: 'empty', label: 'Empty QR code', details: {}, warnings: [] };
  const scheme = (/^([a-z][a-z0-9+.-]*):/i.exec(text)?.[1] || '').toLowerCase();

  if (scheme === 'upi') return sort(upiResult(text, 'UPI payment'));
  const appUpi = UPI_APP_SCHEMES.exec(text);
  if (appUpi) {
    const query = text.includes('?') ? text.slice(text.indexOf('?')) : '';
    return sort(upiResult(`upi://${appUpi[1].toLowerCase()}${query}`, 'UPI payment (opens a payment app)'));
  }
  if (/^000201/.test(text)) {
    const emv = parseEmvQr(text);
    if (emv) {
      const extra = [];
      if (!emv.vpa) {
        return sort({ kind: 'merchant-qr', label: 'Bharat QR / card merchant code', details: emv, warnings: [warn('high', 'you-pay', 'Scanning this QR sends money from you', 'This is a merchant payment code. You never scan a QR to receive money.')] });
      }
      if (emv.currency && emv.currency !== '356') extra.push(warn('caution', 'foreign-currency', 'Amount is not in rupees', `Currency code ${emv.currency} is not INR (356).`));
      const params = new URLSearchParams({ pa: emv.vpa });
      if (emv.merchantName) params.set('pn', emv.merchantName);
      if (emv.amount) params.set('am', emv.amount);
      if (emv.mcc) params.set('mc', emv.mcc);
      return sort(upiResult('upi://pay?' + params.toString(), 'Bharat QR merchant payment', extra));
    }
  }

  if (DANGEROUS_SCHEMES.has(scheme)) {
    return sort({ kind: 'dangerous', label: `${scheme}: link`, details: { scheme }, warnings: [warn('high', 'dangerous-scheme', `Runs or opens local content (${scheme}:)`, 'QR codes should not contain script, data or local-file links. Do not open it.')] });
  }

  if (scheme === 'http' || scheme === 'https') {
    const { info, warnings } = urlWarnings(text);
    return sort({ kind: 'url', label: 'Web link', details: { host: info?.hostname || hostOf(text) }, url: info, warnings });
  }

  if (scheme === 'wifi') {
    const wifi = parseWifi(text);
    const security = (wifi.T || '').toUpperCase();
    const warnings = [];
    if (!security || security === 'NOPASS' || !wifi.P) {
      warnings.push(warn('caution', 'open-wifi', 'Joins an open Wi-Fi network', 'Anyone nearby can see traffic on an open network, and fake hotspots can show copied bank login pages.'));
    } else if (security === 'WEP') {
      warnings.push(warn('caution', 'weak-wifi', 'Uses old WEP security', 'WEP is easy to break. Avoid banking on this network.'));
    }
    if (/^(?:true|1)$/i.test(wifi.H || '')) warnings.push(warn('caution', 'hidden-wifi', 'Joins a hidden network', 'Hidden networks are unusual for public Wi-Fi.'));
    const claim = claimedIdentity(wifi.S || '');
    if (claim) warnings.push(warn('caution', 'wifi-brand-name', `Network name mentions ${claim.name.toUpperCase()}`, 'Banks and government offices do not ask you to join Wi-Fi by QR code.'));
    warnings.push(warn('caution', 'joins-network', 'Connects your phone to a network', 'The network owner can see and redirect traffic that is not encrypted.'));
    return sort({ kind: 'wifi', label: 'Wi-Fi network', details: { ssid: wifi.S || '', security: security || 'none', hidden: /^(?:true|1)$/i.test(wifi.H || '') }, warnings });
  }

  if (/^begin:vcard/i.test(text) || scheme === 'mecard') {
    const contact = parseContact(text);
    const warnings = [];
    const who = [...contact.names, ...contact.orgs].join(' ');
    const claim = claimedIdentity(who);
    if (claim) warnings.push(warn('caution', 'contact-claims-brand', `Contact claims to be ${claim.name.toUpperCase()}`, 'Saving a contact under a bank or government name makes later calls and messages from it look official. Check the number on the official website.'));
    for (const phone of contact.phones.slice(0, 5)) warnings.push(...phoneWarnings(phone, 'Contact has'));
    for (const url of contact.urls.slice(0, 3)) {
      const link = /^https?:/i.test(url) ? url : 'https://' + url;
      warnings.push(...urlWarnings(link).warnings);
    }
    return sort({ kind: 'contact', label: 'Contact card', details: contact, warnings });
  }

  if (scheme === 'tel') {
    const number = decodeURIComponentSafe(text.slice(4));
    return sort({ kind: 'phone', label: 'Phone call', details: { number }, warnings: phoneWarnings(number, 'Calls') });
  }

  if (scheme === 'sms' || scheme === 'smsto' || scheme === 'mms' || scheme === 'mmsto') {
    let number = '';
    let body = '';
    const rest = text.slice(scheme.length + 1);
    if (scheme.endsWith('to')) {
      const colon = rest.indexOf(':');
      number = colon >= 0 ? rest.slice(0, colon) : rest;
      body = colon >= 0 ? rest.slice(colon + 1) : '';
    } else {
      const q = rest.indexOf('?');
      number = q >= 0 ? rest.slice(0, q) : rest;
      body = q >= 0 ? new URLSearchParams(rest.slice(q + 1)).get('body') || '' : '';
    }
    number = decodeURIComponentSafe(number);
    const warnings = [warn('caution', 'sends-sms', 'Sends a text message from your phone', 'Check the number and the text before sending. Some scams use your SMS to register your number on their device.')];
    warnings.push(...phoneWarnings(number, 'Texts'));
    if (/\b(?:reg|register|link|bind|verify|activate|upi)\b/i.test(body) || /^[A-Z0-9]{16,}$/.test(body.trim())) {
      warnings.push(warn('high', 'sms-binding', 'Message looks like a device-registration code', 'Sending a prepared code by SMS can link your bank or UPI account to someone else’s phone.'));
    }
    return sort({ kind: 'sms', label: 'Text message', details: { number, body: body.slice(0, 500) }, warnings });
  }

  if (scheme === 'mailto') {
    return sort({ kind: 'email', label: 'Email', details: { to: decodeURIComponentSafe(text.slice(7).split('?')[0]) }, warnings: [] });
  }

  if (scheme === 'geo') return { kind: 'location', label: 'Map location', details: { coordinates: text.slice(4, 100) }, warnings: [] };

  if (scheme === 'intent' || scheme === 'market' || scheme === 'itms-apps' || scheme === 'itms-services') {
    const pkg = /[;?&](?:package|id)=([a-z0-9._]+)/i.exec(text)?.[1] || '';
    const fallback = /S\.browser_fallback_url=([^;]+)/i.exec(text)?.[1];
    const warnings = [warn('caution', 'opens-app', pkg ? `Opens or installs the app ${pkg}` : 'Opens an app on your phone',
      'Check the app is the one you expect. Scam QR codes push fake bank, KYC and remote-access apps.')];
    if (scheme === 'itms-services') warnings.unshift(warn('high', 'app-download', 'Installs an app from outside the App Store', 'Enterprise app installs bypass Apple’s review. Do not install it.'));
    if (/anydesk|teamviewer|rustdesk|airdroid|quicksupport|screenshare|remote/i.test(pkg)) {
      warnings.unshift(warn('high', 'remote-access-app', 'Installs a remote-access app', 'Scammers use screen-sharing apps to watch you type your PIN and OTPs. Do not install it at someone’s request.'));
    }
    if (fallback) warnings.push(...urlWarnings(decodeURIComponentSafe(fallback)).warnings);
    return sort({ kind: 'app-link', label: 'App link', details: { package: pkg }, warnings });
  }

  if (['bitcoin', 'ethereum', 'litecoin', 'tron', 'solana', 'usdt', 'dogecoin', 'bitcoincash'].includes(scheme)) {
    return sort({ kind: 'crypto', label: 'Cryptocurrency payment', details: { address: text.slice(scheme.length + 1).split('?')[0].slice(0, 120) },
      warnings: [warn('high', 'crypto-payment', 'Sends cryptocurrency', 'Crypto payments cannot be reversed, and scams that promise returns or ask for “fees” in crypto are common.')] });
  }

  if (scheme && /^[a-z][a-z0-9+.-]*:\/\//i.test(text)) {
    const warnings = [warn('caution', 'opens-app', `Opens an app (${scheme}://)`, 'This code opens an app on your phone rather than a web page. Check what it does before you continue.')];
    const embedded = /[?&](?:url|link|redirect|u)=([^&]+)/i.exec(text)?.[1];
    if (embedded && /^https?%3A|^https?:/i.test(embedded)) warnings.push(...urlWarnings(decodeURIComponentSafe(embedded)).warnings);
    if (/^(?:whatsapp|tg|telegram|viber|signal):/i.test(text)) warnings[0] = warn('caution', 'opens-chat', 'Opens a chat app', 'Strangers who move you to WhatsApp or Telegram for “tasks”, jobs or investments are a common scam.');
    return sort({ kind: 'app-link', label: 'App link', details: { scheme }, warnings });
  }

  // Plain text: look for a bare web address or a UPI ID inside it.
  const warnings = [];
  const urlInText = /(?:https?:\/\/|www\.)[^\s<>"']+|\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|in|net|org|xyz|top|ly|me|io|co|app|link|site|online|info|shop|club|live)\/[^\s<>"']*/i.exec(text);
  if (urlInText) {
    const link = /^https?:/i.test(urlInText[0]) ? urlInText[0] : 'https://' + urlInText[0];
    warnings.push(...urlWarnings(link).warnings);
  }
  if (/\b[a-z0-9._-]{2,}@(?:ybl|ibl|axl|paytm|ptyes|ptaxis|pthdfc|ptsbi|okaxis|okhdfcbank|okicici|oksbi|upi|apl|yapl|ikwik|axisbank|icici|sbi|hdfcbank|kotak|freecharge|airtel|jio)\b/i.test(text)) {
    warnings.push(warn('caution', 'upi-id-in-text', 'Contains a UPI ID', 'Only pay a UPI ID you have confirmed with the person, by a call you made yourself.'));
  }
  return sort({ kind: 'text', label: 'Text', details: { url: urlInText ? urlInText[0] : '' }, warnings });
}

function decodeURIComponentSafe(value) {
  try { return decodeURIComponent(value); } catch { return value; }
}
