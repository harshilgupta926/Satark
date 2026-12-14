/**
 * Header-only email checks: Received chain, Message-ID, ARC, Date and sender identity.
 * Pure string parsing. No DNS or network lookups; results are review signals, not proof.
 */

const MAX_HOPS = 30;
const MAX_HEADER_VALUE = 2000;
const CLOCK_SKEW_SECONDS = 120;
const LARGE_GAP_SECONDS = 6 * 60 * 60;
const IPV4_RE = /\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b/;
const HOSTNAME_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$/i;

/** Every header in order, including repeats (Received, ARC-*). Folded lines are joined. */
export function listHeaders(rawHeaderBlock) {
  const out = [];
  const unfolded = String(rawHeaderBlock || '').replace(/\r?\n[ \t]+/g, ' ');
  for (const line of unfolded.split(/\r?\n/)) {
    const colon = line.indexOf(':');
    if (colon <= 0) continue;
    const name = line.slice(0, colon).trim().toLowerCase();
    if (!/^[a-z0-9-]+$/.test(name)) continue;
    out.push([name, line.slice(colon + 1).trim().slice(0, MAX_HEADER_VALUE)]);
    if (out.length >= 400) break;
  }
  return out;
}

function valuesOf(list, name) {
  return list.filter(([n]) => n === name).map(([, v]) => v);
}

export function addressDomain(value) {
  const text = String(value || '');
  const angle = text.match(/<[^<>]*@([a-z0-9.-]+\.[a-z]{2,})\s*>/i);
  const match = angle || text.match(/@([a-z0-9.-]+\.[a-z]{2,})/i);
  return match ? match[1].toLowerCase().replace(/\.$/, '') : '';
}

/** True when the names are equal or one is a subdomain of the other (mail.corp.test vs corp.test). */
export function sameOrSubdomain(a, b) {
  if (!a || !b) return true;
  const x = a.toLowerCase();
  const y = b.toLowerCase();
  return x === y || x.endsWith('.' + y) || y.endsWith('.' + x);
}

/** Rough organisational domain: last two labels, or three for short second-level labels like co.uk. */
function baseDomain(host) {
  const labels = String(host || '').toLowerCase().replace(/\.$/, '').split('.').filter(Boolean);
  if (labels.length <= 2) return labels.join('.');
  const tld = labels[labels.length - 1];
  const sld = labels[labels.length - 2];
  const keep = tld.length === 2 && sld.length <= 3 ? 3 : 2;
  return labels.slice(-keep).join('.');
}

function isIpLiteral(value) {
  const v = String(value || '').replace(/^\[|\]$/g, '').replace(/^ipv6:/i, '');
  return IPV4_RE.test(v) && v.match(IPV4_RE)[0] === v || (/^[0-9a-f:.]+$/i.test(v) && v.includes(':'));
}

function cleanIp(value) {
  return String(value || '').replace(/^\[|\]$/g, '').replace(/^ipv6:/i, '').toLowerCase();
}

/** Private, loopback, link-local and shared ranges count as internal. Documentation ranges do not. */
export function isInternalIp(ip) {
  const v = cleanIp(ip);
  const m = v.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (m) {
    const [a, b] = [Number(m[1]), Number(m[2])];
    return a === 10 || a === 127 || a === 0 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)
      || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127);
  }
  if (v.includes(':')) {
    return v === '::1' || v === '::' || /^f[cd][0-9a-f]{2}:/.test(v) || /^fe[89ab][0-9a-f]:/.test(v);
  }
  return false;
}

function usableHostname(value) {
  const v = String(value || '').toLowerCase().replace(/\.$/, '');
  if (!v || v === 'unknown' || v === 'localhost' || isIpLiteral(v)) return '';
  return HOSTNAME_RE.test(v) ? v : '';
}

function parseTimestamp(raw) {
  const cleaned = String(raw || '').replace(/\([^)]*\)/g, ' ').replace(/\s+/g, ' ').trim();
  if (!cleaned) return null;
  const ms = Date.parse(cleaned);
  return Number.isFinite(ms) ? ms : null;
}

/** Parse one Received header value into a hop. */
export function parseReceived(value) {
  const raw = String(value || '').slice(0, MAX_HEADER_VALUE);
  const semi = raw.lastIndexOf(';');
  const route = semi >= 0 ? raw.slice(0, semi) : raw;
  const dateText = semi >= 0 ? raw.slice(semi + 1).trim() : '';
  const fromSection = (route.match(/\bfrom\s+([\s\S]*?)(?=\s\bby\s|$)/i) || [])[1] || '';
  const bySection = (route.match(/\bby\s+(\S+)/i) || [])[1] || '';
  const withProto = (route.match(/\bwith\s+([A-Za-z0-9_-]+)/i) || [])[1] || '';

  const token = (fromSection.match(/^(\S+)/) || [])[1] || '';
  const comment = (fromSection.match(/\(([^)]*)\)/) || [])[1] || '';
  let helo = '';
  let rdns = '';
  let ip = '';

  const heloInComment = comment.match(/\b(?:helo|ehlo)[=\s]+([^\s)\]]+)/i);
  if (isIpLiteral(token)) {
    ip = cleanIp(token);
    if (heloInComment) helo = heloInComment[1];
  } else if (heloInComment) {
    // qmail style: "from rdns (HELO helo)"
    rdns = token;
    helo = heloInComment[1];
  } else {
    helo = token;
    const first = (comment.trim().match(/^([^\s[\]]+)/) || [])[1] || '';
    if (first && !isIpLiteral(first)) rdns = first;
  }
  if (!ip) {
    const bracketed = fromSection.match(/\[(?:ipv6:)?([0-9a-f:.]+)\]/i);
    const bare = fromSection.match(IPV4_RE);
    ip = bracketed ? cleanIp(bracketed[1]) : bare ? bare[0] : '';
  }

  const timeMs = parseTimestamp(dateText);
  return {
    from: String(helo || rdns || '').slice(0, 120),
    helo: usableHostname(helo),
    rdns: usableHostname(rdns),
    ip: ip.slice(0, 64),
    by: bySection.replace(/[;()]+$/g, '').slice(0, 120),
    with: withProto.slice(0, 24),
    time: timeMs === null ? null : new Date(timeMs).toISOString(),
    timeMs,
  };
}

/**
 * Received headers are prepended by each server, so the last header is the oldest hop.
 * Hops are returned oldest first.
 */
export function analyzeReceivedChain(receivedValues) {
  const hops = receivedValues.slice(0, MAX_HOPS).map(parseReceived).reverse();
  const outOfOrder = [];
  const largeGaps = [];
  const heloMismatches = [];
  let prev = null;
  hops.forEach((hop, index) => {
    hop.index = index + 1;
    hop.gapSeconds = null;
    if (prev && prev.timeMs !== null && hop.timeMs !== null) {
      hop.gapSeconds = Math.round((hop.timeMs - prev.timeMs) / 1000);
      if (hop.gapSeconds < -CLOCK_SKEW_SECONDS) outOfOrder.push(hop.index);
      else if (hop.gapSeconds > LARGE_GAP_SECONDS) largeGaps.push(hop.index);
    }
    if (hop.timeMs !== null) prev = hop;
    hop.heloMismatch = Boolean(hop.helo && hop.rdns && baseDomain(hop.helo) !== baseDomain(hop.rdns));
    if (hop.heloMismatch) heloMismatches.push(hop.index);
  });
  const external = hops.find(hop => hop.ip && !isInternalIp(hop.ip)) || null;
  return {
    hops: hops.map(({ timeMs: _t, ...rest }) => rest),
    firstExternal: external ? { index: external.index, ip: external.ip, host: external.rdns || external.helo || '' } : null,
    outOfOrder,
    largeGaps,
    heloMismatches,
  };
}

const VERDICT_RE = (mech) => new RegExp(`\\b${mech}=(pass|fail|softfail|neutral|none|temperror|permerror|policy)\\b`, 'i');

function parseArc(list) {
  const results = valuesOf(list, 'arc-authentication-results').slice(0, 10).map((value) => {
    const pick = (mech) => ((value.match(VERDICT_RE(mech)) || [])[1] || 'unknown').toLowerCase();
    return {
      instance: Number((value.match(/\bi=(\d+)/i) || [])[1] || 0),
      spf: pick('spf'),
      dkim: pick('dkim'),
      dmarc: pick('dmarc'),
      arc: pick('arc'),
    };
  }).sort((a, b) => a.instance - b.instance);
  const seals = valuesOf(list, 'arc-seal').map((value) => ({
    instance: Number((value.match(/\bi=(\d+)/i) || [])[1] || 0),
    cv: ((value.match(/\bcv=(none|pass|fail)\b/i) || [])[1] || 'unknown').toLowerCase(),
  })).sort((a, b) => a.instance - b.instance);
  const latestSeal = seals[seals.length - 1] || null;
  return {
    present: results.length > 0 || seals.length > 0,
    sets: Math.max(results.length, seals.length),
    results,
    chain: latestSeal ? latestSeal.cv : 'none',
  };
}

function finding(id, label, severity, evidence, note) {
  return { id, label, severity, evidence: String(evidence || '').slice(0, 180), note };
}

/**
 * Run all header checks over the ordered header list.
 * Returns parsed facts plus `findings`, each a short review signal with an honest severity.
 */
export function analyzeHeaderSet(list) {
  const first = (name) => valuesOf(list, name)[0] || '';
  const fromDomain = addressDomain(first('from'));
  const received = analyzeReceivedChain(valuesOf(list, 'received'));
  const messageId = first('message-id');
  const messageIdDomain = ((messageId.match(/@([a-z0-9.-]+\.[a-z]{2,})\s*>?\s*$/i) || [])[1] || '').toLowerCase();
  const arc = parseArc(list);
  const dateMissing = !first('date');

  const identity = [
    ['From', first('from')],
    ['Sender', first('sender')],
    ['Reply-To', first('reply-to')],
    ['Return-Path', first('return-path')],
  ].map(([field, value]) => {
    const domain = addressDomain(value);
    return { field, domain, matchesFrom: field === 'From' || !domain || !fromDomain ? null : sameOrSubdomain(domain, fromDomain) };
  });

  const findings = [];
  for (const index of received.outOfOrder) {
    const hop = received.hops[index - 1];
    findings.push(finding('received-out-of-order', 'Received times go backwards', 'low',
      `hop ${index}: ${hop.gapSeconds}s`, 'A server stamped an earlier time than the one before it. Clock drift can do this; so can forged headers.'));
  }
  for (const index of received.largeGaps) {
    const hop = received.hops[index - 1];
    findings.push(finding('received-large-gap', 'Long delay between mail servers', 'low',
      `hop ${index}: ${Math.round(hop.gapSeconds / 3600)}h`, 'Queued or retried mail can cause this. Old headers pasted onto new mail can too.'));
  }
  for (const index of received.heloMismatches) {
    const hop = received.hops[index - 1];
    findings.push(finding('helo-rdns-mismatch', 'Server name differs from its reverse-DNS name', 'low',
      `hop ${index}: ${hop.helo} vs ${hop.rdns}`, 'Read from the header only, no DNS lookup. Common with cloud senders.'));
  }
  if (fromDomain && messageIdDomain && !sameOrSubdomain(fromDomain, messageIdDomain)) {
    findings.push(finding('message-id-domain', 'Message-ID domain differs from From domain', 'low',
      `${fromDomain} → ${messageIdDomain}`, 'Common when a mailing service sends for a brand.'));
  }
  const arcFails = arc.results.filter(r => [r.spf, r.dkim, r.dmarc].some(v => v === 'fail' || v === 'softfail'));
  if (arcFails.length) {
    const r = arcFails[arcFails.length - 1];
    findings.push(finding('arc-fail', 'A forwarding server recorded a failed check', 'medium',
      `i=${r.instance}: SPF=${r.spf}, DKIM=${r.dkim}, DMARC=${r.dmarc}`, 'From ARC headers added by relays. SATARK does not verify them.'));
  }
  if (arc.chain === 'fail') {
    findings.push(finding('arc-chain-fail', 'ARC chain marked as broken', 'medium', 'cv=fail',
      'A relay reported the forwarding chain did not validate. SATARK does not verify it.'));
  }
  if (dateMissing) {
    findings.push(finding('date-missing', 'No Date header', 'low', 'Date: missing', 'Real mail servers almost always add one.'));
  }
  const sender = identity.find(row => row.field === 'Sender');
  if (sender && sender.matchesFrom === false) {
    findings.push(finding('sender-differs', 'Sender domain differs from From domain', 'low',
      `${fromDomain} → ${sender.domain}`, 'Often a service sending on behalf of someone.'));
  }

  return {
    received,
    messageId: { domain: messageIdDomain, differsFromFrom: Boolean(fromDomain && messageIdDomain && !sameOrSubdomain(fromDomain, messageIdDomain)) },
    arc,
    dateMissing,
    identity,
    findings,
  };
}
