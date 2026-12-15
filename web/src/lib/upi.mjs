// Reads UPI payment links (upi://pay, upi://collect, upi://mandate) as found in
// QR codes, following the field names of NPCI's UPI Linking Specification
// (pa, pn, am, mc, tn, tr, tid, cu, mode, purpose, url). Runs in the browser and
// in Node: no imports beyond plain data, no network.
//
// Warnings are signs to stop and check. No warning is never a safety verdict.

import { BRANDS } from './link-identity.mjs';
import { BRAND_UPI_HANDLES, GOVERNMENT_NAMES, KNOWN_UPI_HANDLES, RECEIVE_LURE_WORDS } from './upi-handles.mjs';

export const UPI_FIELDS = Object.freeze(['pa', 'pn', 'am', 'mc', 'tn', 'tr', 'tid', 'cu', 'mode', 'purpose', 'url']);
export const LARGE_AMOUNT_INR = 10_000;
const MAX_URI_LENGTH = 2048;
const ACTIONS = new Set(['pay', 'collect', 'mandate']);
// UPI ID: user part of letters, digits, dot, hyphen, underscore; handle of letters and digits.
const VPA_PATTERN = /^[a-z0-9][a-z0-9._-]{0,254}@[a-z][a-z0-9.-]{1,63}$/i;
const BANK_HANDLES = new Set(Object.values(BRAND_UPI_HANDLES).flat());
const AMOUNT_PATTERN = /^\d{1,9}(?:\.\d{1,2})?$/;

/** True when the text is any upi: URI, well formed or not. */
export function isUpiUri(text) {
  return /^\s*upi:/i.test(String(text ?? ''));
}

function decodeComponent(raw) {
  try {
    return { ok: true, value: decodeURIComponent(raw.replace(/\+/g, ' ')) };
  } catch {
    return { ok: false, value: raw };
  }
}

/**
 * Parse a upi:// URI. Returns { ok, action, fields, problems, vpa } where fields
 * holds the decoded values of the known parameters and problems lists what is
 * malformed. ok is false when the payee address cannot be trusted at all.
 */
export function parseUpiUri(text) {
  const raw = String(text ?? '').trim();
  const problems = [];
  const fields = {};
  const result = { ok: false, raw, action: '', fields, extra: {}, problems, vpa: null, conflicts: [] };
  if (!isUpiUri(raw)) {
    problems.push('Not a UPI link.');
    return result;
  }
  if (raw.length > MAX_URI_LENGTH) {
    problems.push('The UPI link is unusually long.');
    return result;
  }
  const match = /^upi:\/\/([a-z]+)\/?(?:\?(.*))?$/is.exec(raw);
  if (!match) {
    problems.push('The UPI link is not in the standard upi://pay?… form.');
    return result;
  }
  result.action = match[1].toLowerCase();
  if (!ACTIONS.has(result.action)) problems.push(`Unknown UPI action “${result.action}”.`);

  for (const part of (match[2] ?? '').split('&')) {
    if (!part) continue;
    const eq = part.indexOf('=');
    const name = decodeComponent(eq === -1 ? part : part.slice(0, eq)).value.trim().toLowerCase();
    const decoded = decodeComponent(eq === -1 ? '' : part.slice(eq + 1));
    if (!decoded.ok) problems.push(`The “${name}” field has broken percent-encoding.`);
    const value = decoded.value.trim();
    const target = UPI_FIELDS.includes(name) ? fields : result.extra;
    if (Object.hasOwn(target, name)) {
      problems.push(`The “${name}” field appears more than once.`);
      if (target[name] !== value && (name === 'pa' || name === 'am')) result.conflicts.push(name);
      continue; // keep the first value, as most UPI apps do
    }
    target[name] = value;
  }

  if (!fields.pa) {
    problems.push('No payee UPI ID (pa).');
  } else if (!VPA_PATTERN.test(fields.pa)) {
    problems.push(`The payee UPI ID “${fields.pa}” is not a valid UPI ID.`);
  } else {
    const at = fields.pa.lastIndexOf('@');
    result.vpa = { address: fields.pa.toLowerCase(), user: fields.pa.slice(0, at).toLowerCase(), handle: fields.pa.slice(at + 1).toLowerCase() };
  }
  if (fields.am !== undefined && fields.am !== '' && !AMOUNT_PATTERN.test(fields.am)) {
    problems.push(`The amount “${fields.am}” is not a valid amount.`);
  }
  if (fields.cu && fields.cu.toUpperCase() !== 'INR') problems.push(`Currency is “${fields.cu}”, not INR.`);

  result.ok = Boolean(result.vpa) && ACTIONS.has(result.action);
  return result;
}

/** Amount in rupees, or null when none (or not a valid number) is preset. */
export function presetAmount(parsed) {
  const value = parsed?.fields?.am;
  if (!value || !AMOUNT_PATTERN.test(value)) return null;
  const amount = Number(value);
  return amount > 0 ? amount : null;
}

export function formatInr(amount) {
  return '₹' + amount.toLocaleString('en-IN', { minimumFractionDigits: amount % 1 ? 2 : 0, maximumFractionDigits: 2 });
}

function words(text) {
  return String(text ?? '').toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
}

function containsPhrase(text, phrase) {
  const haystack = ' ' + words(text).join(' ') + ' ';
  return haystack.includes(' ' + words(phrase).join(' ') + ' ');
}

/** The bank, brand or public body a payee name claims to be, or null. */
export function claimedIdentity(name) {
  const tokens = words(name);
  if (!tokens.length) return null;
  const compact = tokens.join('');
  for (const brand of Object.keys(BRANDS)) {
    if (tokens.includes(brand) || (brand.length >= 5 && compact.includes(brand))) return { kind: 'brand', name: brand };
  }
  for (const body of GOVERNMENT_NAMES) {
    if (containsPhrase(name, body)) return { kind: 'government', name: body };
  }
  return null;
}

function displayName(claim) {
  return claim.name.length <= 4 ? claim.name.toUpperCase() : claim.name.replace(/\b[a-z]/g, letter => letter.toUpperCase());
}

/**
 * Warning signs for a parsed UPI link, most serious first. Each is
 * { id, severity: 'high' | 'caution', title, detail }.
 */
export function upiWarnings(parsed) {
  const warnings = [];
  const add = (id, severity, title, detail) => warnings.push({ id, severity, title, detail });
  const { fields, action, vpa } = parsed;

  if (action === 'collect') {
    add('you-pay', 'high', 'This is a payment request', 'Approving it sends money from your account. You never approve a request to receive money.');
  } else if (action === 'mandate') {
    add('you-pay', 'high', 'This sets up repeated debits', 'Approving it lets the payee take money from your account again and again.');
  } else {
    add('you-pay', 'high', 'Scanning this QR sends money from you', 'Any UPI QR is for paying. You never scan a QR or enter your UPI PIN to receive money.');
  }

  const lureText = [fields.pn, fields.tn].filter(Boolean).join(' ');
  const lure = RECEIVE_LURE_WORDS.find(word => containsPhrase(lureText, word));
  if (lure) {
    add('receive-lure', 'high', `Says “${lure}”, but you would be paying`, 'Refunds, prizes and cashback never need you to scan a QR. This is a common scam.');
  }

  const claim = claimedIdentity(fields.pn);
  if (claim && vpa) {
    const owned = claim.kind === 'brand' ? BRAND_UPI_HANDLES[claim.name] ?? [] : [];
    if (!owned.includes(vpa.handle)) {
      add('identity-mismatch', 'high', `Payee name claims to be ${displayName(claim)}`, `But the UPI ID ${vpa.address} does not belong to ${displayName(claim)}.`);
    }
  }

  if (parsed.conflicts?.length) {
    add('conflicting-fields', 'high', 'The link gives two different values for the payee or amount', 'Apps differ on which one they use, so you may pay someone other than the name shown. Do not pay.');
  }
  const nameVpa = /[a-z0-9._-]+@[a-z][a-z0-9.-]+/i.exec(fields.pn ?? '')?.[0];
  if (nameVpa && vpa && nameVpa.toLowerCase() !== vpa.address) {
    add('name-shows-other-id', 'high', 'The payee name shows a different UPI ID', `The name contains ${nameVpa}, but the money goes to ${vpa.address}.`);
  }

  if (parsed.problems.length) {
    add('malformed', parsed.ok ? 'caution' : 'high', parsed.ok ? 'Something in this UPI link is off' : 'This UPI link is broken or incomplete', parsed.problems.join(' '));
  }

  const amount = presetAmount(parsed);
  if (amount !== null) {
    if (amount >= LARGE_AMOUNT_INR) {
      add('large-amount', 'high', `Large amount: ${formatInr(amount)}`, 'Check the amount before you enter your PIN.');
    } else {
      add('preset-amount', 'caution', `Amount already filled in: ${formatInr(amount)}`, 'Only pay if you agreed to this exact amount.');
    }
  }

  if (vpa && !KNOWN_UPI_HANDLES.includes(vpa.handle) && !BANK_HANDLES.has(vpa.handle)) {
    add('unknown-handle', 'caution', `@${vpa.handle} is not on NPCI's list of UPI app handles`, 'Some bank apps use other handles. Check who you are paying.');
  }

  return warnings;
}

/** True when the QR shows signs beyond the plain fact that it is a payment QR. */
export function hasScamSigns(warnings) {
  return warnings.some(warning => warning.severity === 'high' && warning.id !== 'you-pay');
}

/** Parse and assess in one step, for the QR page. */
export function inspectUpi(text) {
  const parsed = parseUpiUri(text);
  const warnings = upiWarnings(parsed);
  return { parsed, warnings, scamSigns: hasScamSigns(warnings) };
}
