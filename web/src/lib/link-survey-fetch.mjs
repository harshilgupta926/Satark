// Server-only fetcher for the live link survey. It visits one user-supplied link the way a
// very cautious browser with JavaScript, cookies and forms switched off would, and hands
// the bytes to the pure analyser. Nothing it reads is ever returned to the caller as-is.
//
// Safety design:
// - DNS is resolved here and every answer must be a public address (link-survey-guard.mjs).
// - The socket is pinned to the vetted address with a custom `lookup`, so a second DNS
//   answer (DNS rebinding) cannot redirect the connection. Host header, TLS SNI and
//   certificate name checks still use the real host name. The connected peer address is
//   checked again once the socket connects.
// - Ports 80/443 only, no credentials, GET only, no cookies, no Referer, no proxies.
// - Redirects are followed by hand (at most MAX_HOPS), re-validating every hop.
// - One deadline covers DNS and every hop; bodies are capped after decompression.
import http from 'node:http';
import https from 'node:https';
import { isIP } from 'node:net';
import { lookup as dnsLookup } from 'node:dns/promises';
import zlib from 'node:zlib';
import { checkRedirectTarget, checkSurveyUrl, displayUrl, vetResolvedAddresses } from './link-survey-guard.mjs';
import { isPublicIpAddress } from './public-ip.mjs';

export const MAX_HOPS = 8;
export const MAX_BODY_BYTES = 2 * 1024 * 1024;
export const DEADLINE_MS = 10_000;
export const USER_AGENT = 'SATARK-LinkCheck/1.0 (+safety survey; no scripts, no cookies)';
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

class SurveyStop extends Error {
  /** @param {string} code @param {string} message */
  constructor(code, message) { super(message); this.code = code; }
}

/** Default resolver: the OS resolver, every address. */
export async function systemResolve(host) {
  return dnsLookup(host, { all: true, verbatim: true });
}

function withDeadline(promise, deadline, code, message) {
  const remaining = deadline - Date.now();
  if (remaining <= 0) return Promise.reject(new SurveyStop('timeout', 'The link took too long to answer.'));
  let timer;
  return Promise.race([
    promise,
    new Promise((_, reject) => { timer = setTimeout(() => reject(new SurveyStop(code, message)), remaining); }),
  ]).finally(() => clearTimeout(timer));
}

function certificateSummary(socket) {
  try {
    if (typeof socket?.getPeerCertificate !== 'function') return null;
    const cert = socket.getPeerCertificate(false);
    if (!cert || !Object.keys(cert).length) return null;
    const pick = value => (Array.isArray(value) ? value[0] : value) || '';
    const altNames = String(cert.subjectaltname || '').split(',').filter(Boolean).length;
    return {
      subject: String(pick(cert.subject?.CN)).slice(0, 120),
      issuer: String(pick(cert.issuer?.O) || pick(cert.issuer?.CN)).slice(0, 120),
      validFrom: cert.valid_from ? new Date(cert.valid_from).toISOString() : null,
      validTo: cert.valid_to ? new Date(cert.valid_to).toISOString() : null,
      altNames,
    };
  } catch {
    return null;
  }
}

const TLS_ERROR = /CERT|SSL|TLS|SELF_SIGNED|UNABLE_TO_VERIFY|ALTNAME|HOSTNAME|EPROTO/i;

/**
 * Default transport: one pinned GET over node:http/https. Returns the status, lowercased
 * headers and a capped, decompressed body (redirect bodies are not read).
 * @param {{ url: URL, address: string, family: number, deadline: number, maxBytes: number }} hop
 */
export function nodeTransport({ url, address, family, deadline, maxBytes }) {
  return new Promise((resolve, reject) => {
    const secure = url.protocol === 'https:';
    const host = url.hostname.replace(/^\[|\]$/g, '');
    const remaining = Math.max(1, deadline - Date.now());
    const pinnedLookup = (_name, options, callback) => {
      const cb = typeof options === 'function' ? options : callback;
      if (options && typeof options === 'object' && options.all) cb(null, [{ address, family }]);
      else cb(null, address, family);
    };
    const request = (secure ? https : http).request({
      protocol: url.protocol,
      hostname: host,
      port: url.port || (secure ? 443 : 80),
      path: url.pathname + url.search,
      method: 'GET',
      agent: false,
      lookup: pinnedLookup,
      ...(secure ? { servername: isIP(host) ? undefined : host, rejectUnauthorized: true } : {}),
      timeout: remaining,
      headers: {
        'User-Agent': USER_AGENT,
        Accept: 'text/html,application/xhtml+xml;q=0.9,*/*;q=0.5',
        'Accept-Language': 'en-IN,en;q=0.8',
        'Accept-Encoding': 'gzip, deflate, br',
        Connection: 'close',
      },
    });
    const timer = setTimeout(() => request.destroy(new SurveyStop('timeout', 'The link took too long to answer.')), remaining);
    const done = (fn, value) => { clearTimeout(timer); fn(value); };
    request.on('socket', socket => {
      socket.once('connect', () => {
        // Belt and braces: the peer must be the address that was vetted.
        const peer = String(socket.remoteAddress || '').replace(/^::ffff:(?=\d+\.)/, '');
        if (peer && (peer !== address || !isPublicIpAddress(peer))) {
          request.destroy(new SurveyStop('private_address', 'The connection did not reach the checked address.'));
        }
      });
    });
    request.on('timeout', () => request.destroy(new SurveyStop('timeout', 'The link took too long to answer.')));
    request.on('error', error => {
      if (error instanceof SurveyStop) return done(reject, error);
      const code = String(error?.code || '');
      if (TLS_ERROR.test(code) || TLS_ERROR.test(String(error?.message || ''))) {
        return done(reject, new SurveyStop('tls', 'The site’s HTTPS certificate could not be verified, so the page was not read.'));
      }
      done(reject, new SurveyStop('connect', 'The site could not be reached.'));
    });
    request.on('response', response => {
      const headers = {};
      for (const [name, value] of Object.entries(response.headers)) headers[name.toLowerCase()] = Array.isArray(value) ? value.join(', ') : String(value ?? '');
      const tls = secure ? { authorized: Boolean(response.socket?.authorized), certificate: certificateSummary(response.socket) } : null;
      const status = response.statusCode || 0;
      if (REDIRECT_STATUSES.has(status) && headers.location) {
        response.destroy();
        return done(resolve, { status, headers, body: new Uint8Array(0), truncated: false, tls });
      }
      const encoding = (headers['content-encoding'] || '').trim().toLowerCase();
      let stream = response;
      if (encoding === 'gzip' || encoding === 'x-gzip') stream = response.pipe(zlib.createGunzip());
      else if (encoding === 'deflate') stream = response.pipe(zlib.createInflate());
      else if (encoding === 'br') stream = response.pipe(zlib.createBrotliDecompress());
      const chunks = [];
      let total = 0;
      let truncated = false;
      let finished = false;
      const finish = () => {
        if (finished) return;
        finished = true;
        const body = new Uint8Array(total);
        let offset = 0;
        for (const chunk of chunks) { body.set(chunk, offset); offset += chunk.byteLength; }
        response.destroy();
        done(resolve, { status, headers, body, truncated, tls });
      };
      stream.on('data', chunk => {
        if (finished) return;
        const room = maxBytes - total;
        if (chunk.byteLength >= room) {
          chunks.push(chunk.subarray(0, room));
          total += room;
          truncated = true;
          if (stream !== response) stream.destroy();
          finish();
          return;
        }
        chunks.push(chunk);
        total += chunk.byteLength;
      });
      stream.on('end', finish);
      stream.on('error', () => {
        // A broken compressed stream still leaves whatever was read; never fail the survey on it.
        truncated = true;
        finish();
      });
      response.on('aborted', () => { truncated = true; finish(); });
    });
    request.end();
  });
}

/**
 * Visit a link with manual, re-validated redirects.
 * @param {string} rawUrl
 * @param {{ resolve?: (host: string) => Promise<Array<{address: string, family?: number}>>, transport?: typeof nodeTransport,
 *   maxHops?: number, maxBytes?: number, deadlineMs?: number, ownHosts?: string[] }} [options]
 */
export async function surveyFetch(rawUrl, {
  resolve = systemResolve, transport = nodeTransport, maxHops = MAX_HOPS, maxBytes = MAX_BODY_BYTES,
  deadlineMs = DEADLINE_MS, ownHosts = [],
} = {}) {
  const first = checkSurveyUrl(rawUrl, { ownHosts });
  if (!first.ok) return { ok: false, refused: true, code: first.code, error: first.error, chain: [] };
  const deadline = Date.now() + deadlineMs;
  const chain = [];
  let current = first;
  try {
    for (let hop = 0; ; hop += 1) {
      let vetted;
      if (current.ipLiteral) {
        vetted = { ok: true, address: current.host, family: isIP(current.host) };
      } else {
        let answers;
        try {
          answers = await withDeadline(Promise.resolve().then(() => resolve(current.host)), deadline, 'timeout', 'Looking up the site took too long.');
        } catch (error) {
          if (error instanceof SurveyStop) throw error;
          throw new SurveyStop('dns', 'The site’s name could not be looked up. It may no longer exist.');
        }
        vetted = vetResolvedAddresses(answers);
      }
      if (!vetted.ok) {
        if (hop === 0) return { ok: false, refused: true, code: vetted.code, error: vetted.error, chain };
        throw new SurveyStop('redirect_private', 'A redirect pointed to a private or reserved network address. SATARK stopped there.');
      }
      const response = await withDeadline(
        transport({ url: current.url, address: vetted.address, family: vetted.family, deadline, maxBytes }),
        deadline, 'timeout', 'The link took too long to answer.');
      chain.push({ url: displayUrl(current.url), host: current.host, status: response.status });
      const location = response.headers.location;
      if (REDIRECT_STATUSES.has(response.status) && location) {
        if (hop + 1 > maxHops) {
          return { ok: true, chain, finalUrl: current.url.href, response, stoppedReason: 'too_many_redirects' };
        }
        const next = checkRedirectTarget(current.url, location, { ownHosts });
        if (!next.ok) {
          return { ok: true, chain, finalUrl: current.url.href, response, stoppedReason: 'redirect_refused', stoppedCode: next.code, stoppedDetail: next.error };
        }
        current = next;
        continue;
      }
      return { ok: true, chain, finalUrl: current.url.href, response, stoppedReason: null };
    }
  } catch (error) {
    const code = error instanceof SurveyStop ? error.code : 'connect';
    const message = error instanceof SurveyStop ? error.message : 'The site could not be reached.';
    return { ok: false, refused: false, code, error: message, chain };
  }
}
