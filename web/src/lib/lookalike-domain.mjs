// Spot domains built to look like a known brand's domain: swapped-in look-alike
// characters (Cyrillic "а" for "a", "rn" for "m"), one-letter typos, extra hyphens or
// words, and the brand's name on a different ending. Runs in the browser and on the
// server, so it has no Node imports and never makes a network request.
//
// The typo and hyphen ideas follow dnstwist's permutation types (character swap,
// omission, insertion, repetition, replacement, hyphenation, homoglyph, TLD swap;
// https://github.com/elceef/dnstwist, Apache-2.0). No dnstwist code is used: instead of
// generating permutations, each host is compared with each brand name directly.
//
// Look-alike characters come from a subset of the Unicode Consortium's confusables.txt
// (UTS #39, Unicode License v3); see ml/build_lookalike_tables.py and NOTICE.md.
import confusables from './data/confusables-latin.json' with { type: 'json' };
import { isBrandDomain, knownBrands, registrableDomain } from './link-identity.mjs';

const CONFUSABLE = /** @type {Record<string, string>} */ (confusables.map);

// Plain-ASCII tricks dnstwist calls homoglyphs; folded after the Unicode map.
const ASCII_FOLDS = [[/rn/g, 'm'], [/vv/g, 'w'], [/0/g, 'o'], [/1/g, 'l']];

// Brand names that are also everyday words or very short. They are still checked for
// look-alike characters and for the exact name on another ending, but not for typos,
// where an ordinary word one letter away (lives, offices) would be a false alarm.
const NO_TYPO_CHECK = new Set(['live', 'office', 'outlook', 'fb', 'wa']);
const MIN_TYPO_LENGTH = 5;
const MIN_NAME_LENGTH = 4;

// Each brand name to compare against, taken from the brand list's real domains.
const TARGETS = (() => {
  const seen = new Map();
  for (const { brand, domains } of knownBrands()) {
    for (const domain of domains) {
      const name = registrableDomain(domain).split('.')[0];
      if (name.length < MIN_NAME_LENGTH || seen.has(name)) continue;
      seen.set(name, { brand, name, domain, plain: name.replace(/-/g, ''), skeleton: skeleton(name), domains });
    }
  }
  return [...seen.values()];
})();

const OFFICIAL = new Set(knownBrands().flatMap(({ domains }) => domains.map(domain => registrableDomain(domain))));

// RFC 3492 Punycode decoding for xn-- labels, so a host from new URL() can be compared as typed.
function decodePunycode(input) {
  const base = 36, tMin = 1, tMax = 26, skew = 38, damp = 700;
  const output = [];
  const basicEnd = input.lastIndexOf('-');
  for (let j = 0; j < Math.max(0, basicEnd); j += 1) output.push(input.charCodeAt(j));
  let i = 0, n = 128, bias = 72;
  for (let index = basicEnd > 0 ? basicEnd + 1 : 0; index < input.length;) {
    const oldi = i;
    for (let w = 1, k = base; ; k += base) {
      if (index >= input.length) return null;
      const code = input.charCodeAt(index++);
      const digit = code - 48 < 10 ? code - 22 : code - 65 < 26 ? code - 65 : code - 97 < 26 ? code - 97 : base;
      if (digit >= base) return null;
      i += digit * w;
      const t = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias;
      if (digit < t) break;
      w *= base - t;
      if (w > 1e9 || i > 1e9) return null;
    }
    const length = output.length + 1;
    let delta = oldi === 0 ? Math.floor((i - oldi) / damp) : (i - oldi) >> 1;
    delta += Math.floor(delta / length);
    let k = 0;
    while (delta > ((base - tMin) * tMax) >> 1) { delta = Math.floor(delta / (base - tMin)); k += base; }
    bias = k + Math.floor(((base - tMin + 1) * delta) / (delta + skew));
    n += Math.floor(i / length);
    i %= length;
    if (n > 0x10ffff) return null;
    output.splice(i, 0, n);
    i += 1;
  }
  return String.fromCodePoint(...output);
}

/** The host with any xn-- labels shown as Unicode. */
export function unicodeHost(hostname) {
  return String(hostname).toLowerCase().replace(/\.$/, '').split('.').map(label => {
    if (!label.startsWith('xn--')) return label;
    return decodePunycode(label.slice(4)) ?? label;
  }).join('.');
}

/** A label with look-alike characters replaced by the plain letters they imitate. */
export function skeleton(label) {
  let out = '';
  for (const char of String(label).normalize('NFKC').toLowerCase()) out += CONFUSABLE[char] ?? char;
  for (const [pattern, letter] of ASCII_FOLDS) out = out.replace(pattern, letter);
  return out;
}

// Optimal string alignment distance (Levenshtein plus swapping two neighbours), stopping early above max.
function editDistance(a, b, max) {
  if (Math.abs(a.length - b.length) > max) return max + 1;
  let prev2 = [];
  let prev = Array.from({ length: b.length + 1 }, (_, j) => j);
  for (let i = 1; i <= a.length; i += 1) {
    const row = [i];
    let best = i;
    for (let j = 1; j <= b.length; j += 1) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      let value = Math.min(prev[j] + 1, row[j - 1] + 1, prev[j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) value = Math.min(value, prev2[j - 2] + 1);
      row.push(value);
      best = Math.min(best, value);
    }
    if (best > max) return max + 1;
    prev2 = prev;
    prev = row;
  }
  return prev[b.length];
}

/**
 * The brand a domain imitates, or null. Only the registrable part (example in
 * login.example.co.in) is compared, and a domain the brand list names as a brand's
 * own is never reported.
 * kind: 'characters' (look-alike letters), 'typo' (one or two letters off),
 * 'hyphen' (hyphens added or removed), 'extra-words' (brand name plus other words),
 * 'ending' (brand name on another ending).
 */
export function lookalikeDomain(hostname) {
  const host = unicodeHost(hostname);
  if (!host || /^[\d.]+$/.test(host) || host.includes(':')) return null;
  const registrable = registrableDomain(host);
  if (OFFICIAL.has(registrable)) return null;
  const label = registrable.split('.')[0];
  if (!label || label.length < 3) return null;
  const shape = skeleton(label);
  const plain = shape.replace(/-/g, '');
  const words = label.split('-').filter(Boolean);
  const result = (target, kind) => ({
    brand: target.brand, imitates: target.domain, kind, official: target.domains, host,
  });

  for (const target of TARGETS) {
    if (isBrandDomain(registrable, target.brand)) return null;
  }
  let fallback = null;
  for (const target of TARGETS) {
    if (label === target.name) {
      if (NO_TYPO_CHECK.has(target.name)) continue;
      return result(target, 'ending');
    }
    if (shape === target.skeleton) return result(target, 'characters');
    if (plain === target.plain && label.includes('-') !== target.name.includes('-')) return result(target, 'hyphen');
    if (!fallback && words.length > 1 && target.name.length >= MIN_TYPO_LENGTH && !NO_TYPO_CHECK.has(target.name)
      && words.some(word => skeleton(word) === target.skeleton)) fallback = result(target, 'extra-words');
    if (!fallback && target.name.length >= MIN_TYPO_LENGTH && !NO_TYPO_CHECK.has(target.name)) {
      const max = target.name.length >= 8 ? 2 : 1;
      if (editDistance(shape, target.skeleton, max) <= max) fallback = result(target, 'typo');
    }
  }
  return fallback;
}

export function lookalikeExplanation(found) {
  const what = {
    characters: 'uses look-alike characters to spell',
    typo: 'is spelled almost like',
    hyphen: 'adds or drops a hyphen in',
    'extra-words': 'adds extra words to',
    ending: 'puts the brand name on a different ending than',
  }[found.kind] || 'imitates';
  return `This address ${what} ${found.imitates}. ${found.brand.toUpperCase()} uses ${found.official.join(', ')}.`;
}
