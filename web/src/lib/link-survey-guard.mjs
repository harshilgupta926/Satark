// Connection guard for the live link survey. Pure functions, no network: they decide
// whether SATARK's server may connect to a URL or a resolved address at all.
import { isIP } from 'node:net';
import { isPublicIpAddress } from './public-ip.mjs';

export const MAX_SURVEY_URL_CHARS = 2048;
const ALLOWED_PORTS = new Set([80, 443]);
// Names that only ever mean "this machine" or "this private network".
const PRIVATE_SUFFIXES = ['localhost', 'local', 'internal', 'intranet', 'lan', 'home', 'corp', 'private', 'home.arpa', 'localdomain', 'onion', 'test', 'invalid', 'example'];

/** Strip IPv6 brackets and a trailing dot from a WHATWG URL hostname. */
export function bareHost(hostname) {
  return String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
}

function refuse(code, error) {
  return { ok: false, code, error };
}

/**
 * Validate one URL the survey is about to request (the first one or any redirect hop).
 * The WHATWG parser normalises numeric hosts (0x7f000001, 2130706433, 127.1) into dotted
 * IPv4, so IP literals in any spelling reach the public-address check.
 * @param {string | URL} value
 * @param {{ ownHosts?: string[] }} [options]
 */
export function checkSurveyUrl(value, { ownHosts = [] } = {}) {
  let url;
  try { url = value instanceof URL ? new URL(value.href) : new URL(String(value)); }
  catch { return refuse('invalid_url', 'That text could not be read as a web address.'); }
  if (url.href.length > MAX_SURVEY_URL_CHARS) return refuse('too_long', 'Web addresses longer than 2,048 characters are not opened.');
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return refuse('scheme', 'Only http:// and https:// links are opened.');
  if (url.username || url.password) return refuse('credentials', 'Links that carry a user name or password are not opened.');
  const port = url.port ? Number(url.port) : (url.protocol === 'https:' ? 443 : 80);
  if (!ALLOWED_PORTS.has(port)) return refuse('port', 'Only the standard web ports (80 and 443) are opened.');
  const host = bareHost(url.hostname);
  if (!host) return refuse('invalid_url', 'A host name is required.');
  if (ownHosts.map(bareHost).includes(host)) return refuse('self', 'SATARK does not open its own address.');
  const version = isIP(host);
  if (version) {
    if (!isPublicIpAddress(host)) return refuse('private_address', 'SATARK does not open addresses on private, local or reserved networks.');
  } else {
    if (!host.includes('.')) return refuse('private_name', 'Single-word host names point inside a private network and are not opened.');
    if (!/^[a-z0-9.-]+$/.test(host) || host.split('.').some(label => !label || label.length > 63)) {
      return refuse('invalid_url', 'The host name is not valid.');
    }
    if (PRIVATE_SUFFIXES.some(suffix => host === suffix || host.endsWith('.' + suffix))) {
      return refuse('private_name', 'That host name belongs to a private or reserved network and is not opened.');
    }
  }
  url.hash = '';
  return { ok: true, url, host, port, ipLiteral: version !== 0 };
}

/**
 * Every resolved address must be public. Refusing when any one is private (rather than
 * picking a public one) stops DNS answers that mix a real address with an internal one.
 * @param {Array<{ address: string, family?: number }>} addresses
 */
export function vetResolvedAddresses(addresses) {
  if (!Array.isArray(addresses) || !addresses.length) return refuse('dns', 'The host name did not resolve to any address.');
  for (const entry of addresses) {
    const address = String(entry?.address || '');
    if (!isIP(address) || !isPublicIpAddress(address)) {
      return refuse('private_address', 'The host name points to a private, local or reserved network address. SATARK does not open it.');
    }
  }
  const chosen = addresses[0];
  return { ok: true, address: String(chosen.address), family: isIP(String(chosen.address)) };
}

/** Resolve a redirect Location against the current URL and validate the result. */
export function checkRedirectTarget(currentUrl, location, options = {}) {
  if (typeof location !== 'string' || !location.trim()) return refuse('redirect_missing', 'The redirect did not say where it goes.');
  let next;
  try { next = new URL(location.trim(), currentUrl); }
  catch { return refuse('invalid_url', 'The redirect points to an address that could not be read.'); }
  return checkSurveyUrl(next, options);
}

/** A short display form of a URL: scheme, host and path only (no query, fragment or credentials). */
export function displayUrl(value) {
  try {
    const url = value instanceof URL ? value : new URL(String(value));
    const text = url.protocol + '//' + url.host + url.pathname;
    return text.length > 160 ? text.slice(0, 157) + '...' : text;
  } catch {
    return '';
  }
}
