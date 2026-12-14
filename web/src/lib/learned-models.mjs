// Inference for SATARK's trained models (see ml/; each model file carries its held-out metrics). Dependency-free and
// bit-for-bit compatible with the Python reference (ml/train_*.py); parity is enforced by tests.
import urlModel from './models/url-host-v4.json' with { type: 'json' };
import urlFullModel from './models/url-full-v1.json' with { type: 'json' };
import popularDomains from './models/popular-domains.json' with { type: 'json' };
import messageModel from './models/message-v2.json' with { type: 'json' };
import emailModel from './models/email-v2.json' with { type: 'json' };
import pdfModel from './models/pdf-v2.json' with { type: 'json' };

export const MODELS = { url: urlModel, url_full: urlFullModel, message: messageModel, email: emailModel, pdf: pdfModel };

// Messages shorter than this are scored by the SMS model, longer ones by the email model.
export const EMAIL_MIN_CHARS = 300;

const bucket = (n, edges) => { for (let i = 0; i < edges.length; i += 1) if (n <= edges[i]) return i; return edges.length; };
const codePoints = (s) => Array.from(s);

export function hostDoc(host) {
  const labels = host.split('.');
  const digits = [...host].filter((c) => c >= '0' && c <= '9').length;
  const hyphens = host.split('-').length - 1;
  const toks = [
    '@len' + bucket(host.length, [8, 12, 16, 20, 25, 32, 45]),
    '@labels' + Math.min(labels.length, 6),
    '@digits' + bucket(digits / Math.max(host.length, 1), [0, 0.1, 0.25, 0.5]),
    '@hyph' + Math.min(hyphens, 4),
    '@tld_' + labels[labels.length - 1],
    /^\d{1,3}(\.\d{1,3}){3}$/.test(host) ? '@ip' : '@noip',
  ];
  return '^' + host + '$ ' + toks.join(' ');
}

export function hostTokens(doc) {
  const space = doc.indexOf(' ');
  const main = codePoints(space < 0 ? doc : doc.slice(0, space));
  const rest = space < 0 ? '' : doc.slice(space + 1);
  const out = new Set();
  for (let n = 3; n <= 5; n += 1) for (let i = 0; i + n <= main.length; i += 1) out.add('c' + main.slice(i, i + n).join(''));
  for (const w of rest.split(' ')) if (w) out.add(w);
  return out;
}

export function messageTokens(text) {
  const t = text.toLowerCase();
  const out = new Set();
  const words = t.replace(/https?:\/\/\S+|www\.\S+/g, ' ').match(/[a-z0-9']+/g) || [];
  words.forEach((w, i) => {
    out.add('w' + w);
    if (i + 1 < words.length) out.add('b' + w + ' ' + words[i + 1]);
  });
  if (/https?:\/\/|www\./.test(t)) out.add('@url');
  if (/\b\d{5,}\b/.test(t)) out.add('@longnum');
  if (/[£$€]\s?\d|\d\s?(?:p|usd|gbp|eur)\b/.test(t)) out.add('@money');
  const letters = [...text].filter((c) => /\p{L}/u.test(c));
  if (letters.length && letters.filter((c) => /\p{Lu}/u.test(c)).length / letters.length > 0.3) out.add('@shouty');
  out.add('@len' + Math.min(Math.floor(codePoints(text).length / 40), 6));
  return out;
}

function decide(model, tokens) {
  let score = model.bias;
  for (const t of tokens) { const w = model.weights[t]; if (w !== undefined) score += w; }
  const band = score >= model.thresholds.high ? 'high' : score >= model.thresholds.elevated ? 'elevated' : 'low';
  return { score, band };
}

export function scoreHost(rawHost) {
  const host = String(rawHost || '').toLowerCase().replace(/^www\./, '').replace(/\.$/, '');
  if (!/^[a-z0-9._-]+$/.test(host) || host.length > 253 || host.split('.').some((label) => !label || label.length > 63 || label.startsWith('-') || label.endsWith('-'))) return null;
  return { ...decide(MODELS.url, hostTokens(hostDoc(host))), model: 'url', version: MODELS.url.name };
}
// Full-URL model (ml/train_url_full_model.py). The URL is split the way Python's urllib.parse.urlsplit and
// parse_qsl do, not with the browser's URL parser, which normalises paths and percent-encoding differently.
function splitLikePython(raw) {
  let rest = String(raw ?? '').trim().replace(/[\t\r\n]/g, '');
  if (!rest) return null;
  if (!rest.includes('://')) rest = 'http://' + rest;
  const colon = rest.indexOf(':');
  if (colon > 0 && /^[A-Za-z][A-Za-z0-9+.-]*$/.test(rest.slice(0, colon))) rest = rest.slice(colon + 1);
  let netloc = '';
  if (rest.startsWith('//')) {
    const end = rest.slice(2).search(/[/?#]/);
    netloc = end < 0 ? rest.slice(2) : rest.slice(2, 2 + end);
    rest = end < 0 ? '' : rest.slice(2 + end);
  }
  const hash = rest.indexOf('#');
  if (hash >= 0) rest = rest.slice(0, hash);
  const question = rest.indexOf('?');
  const query = question >= 0 ? rest.slice(question + 1) : '';
  const pathPart = question >= 0 ? rest.slice(0, question) : rest;
  if (netloc.includes('[') || netloc.includes(']')) return null;
  const hostinfo = netloc.slice(netloc.lastIndexOf('@') + 1);
  let host = hostinfo.split(':')[0].split('%')[0].toLowerCase().replace(/^\.+|\.+$/g, '');
  if (!host || codePoints(host).length > 253 || !/^[a-z0-9._-]+$/.test(host)) return null;
  if (host.startsWith('www.')) host = host.slice(4);
  if (host.split('.').some((label) => !label || label.length > 63 || label.startsWith('-') || label.endsWith('-'))) return null;
  return { host, path: pathPart, query };
}

function unquoteLikePython(value) {
  if (!value.includes('%')) return value;
  let out = '';
  for (const run of value.match(/[\x00-\x7f]+|[^\x00-\x7f]+/gu) || []) {
    if (run.charCodeAt(0) > 0x7f) { out += run; continue; }
    const bytes = [];
    for (let i = 0; i < run.length; i += 1) {
      if (run[i] === '%' && /^[0-9A-Fa-f]{2}$/.test(run.slice(i + 1, i + 3))) { bytes.push(parseInt(run.slice(i + 1, i + 3), 16)); i += 2; }
      else bytes.push(run.charCodeAt(i));
    }
    out += new TextDecoder('utf-8').decode(new Uint8Array(bytes));
  }
  return out;
}

const URL_EXTENSIONS = new Set(['php', 'html', 'htm', 'asp', 'aspx', 'jsp', 'cgi', 'js', 'exe', 'zip', 'apk', 'pdf', 'doc', 'docx', 'shtml']);

const POPULAR = new Set(popularDomains.domains);

// Same rule as registered_domain in ml/train_url_model.py.
function registeredDomain(host) {
  const parts = host.split('.');
  if (parts.length >= 3 && parts[parts.length - 1].length === 2 && ['co', 'com', 'org', 'net', 'gov', 'ac', 'edu'].includes(parts[parts.length - 2])) {
    return parts.slice(-3).join('.');
  }
  return parts.slice(-2).join('.');
}

export function urlPathTokens(rawPath, query) {
  const out = new Set();
  const path = rawPath.replace(/\/+$/, ''); // a trailing slash is cosmetic, as in the Python trainer
  const lowered = path.toLowerCase();
  const segments = lowered.split('/').filter(Boolean);
  out.add('@pdepth' + Math.min(segments.length, 6));
  out.add('@plen' + bucket(codePoints(path).length, [0, 10, 25, 50, 80, 120]));
  const params = [];
  for (const pair of query.split('&')) {
    if (!pair) continue;
    const eq = pair.indexOf('=');
    const name = eq < 0 ? pair : pair.slice(0, eq);
    const value = eq < 0 ? '' : pair.slice(eq + 1);
    params.push([unquoteLikePython(name.replace(/\+/g, ' ')), unquoteLikePython(value.replace(/\+/g, ' '))]);
  }
  out.add('@qn' + Math.min(params.length, 4));
  out.add('@qlen' + bucket(codePoints(query).length, [0, 20, 60, 150]));
  if (segments.length) {
    const last = segments[segments.length - 1];
    if (last.includes('.')) {
      const ext = last.slice(last.lastIndexOf('.') + 1);
      out.add(URL_EXTENSIONS.has(ext) ? '@ext_' + ext : '@ext_other');
    }
  }
  if (path.includes('%') || query.includes('%')) out.add('@pct');
  if (path.includes('@') || query.includes('@')) out.add('@at');
  if (path.includes('//')) out.add('@dslash');
  if (/[a-z0-9.-]+\.(?:com|net|org|io|xyz|top|info)(?![0-9a-z_])/.test(lowered)) out.add('@domain_in_path');
  for (const segment of segments) {
    if (/[0-9a-f]{16,}/.test(segment)) out.add('@hexseg');
    if (/[0-9]{6,}/.test(segment)) out.add('@numseg');
    for (const word of segment.match(/[a-z]{3,20}/g) || []) out.add('w:' + word);
  }
  for (const [rawKey, value] of params) {
    const key = codePoints(rawKey.toLowerCase()).slice(0, 24).join('');
    if (/^[a-z_][a-z0-9_.-]*$/.test(key)) out.add('k:' + key);
    if (value.includes('@')) out.add('@email_in_query');
    const lowerValue = value.toLowerCase();
    if (lowerValue.startsWith('http:') || lowerValue.startsWith('https:') || lowerValue.startsWith('//')) out.add('@url_in_query');
  }
  return out;
}

/** Score a whole URL (host, path and query). Returns null when the host is unusable. */
export function scoreUrl(rawUrl) {
  const parts = splitLikePython(rawUrl);
  if (!parts) return null;
  // Most popular sites and brands' own domains get no learned link score (see ml/build_popular_domains.py);
  // lookalikes of them are caught by the impersonation check instead.
  if (POPULAR.has(registeredDomain(parts.host))) return { score: 0, band: 'low', model: 'popular_domain', version: MODELS.url_full.name };
  const tokens = hostTokens(hostDoc(parts.host));
  for (const token of urlPathTokens(parts.path, parts.query)) tokens.add(token);
  return { ...decide(MODELS.url_full, tokens), model: 'url_full', version: MODELS.url_full.name };
}

export function scoreMessage(text) {
  const trimmed = String(text || '').trim();
  const length = codePoints(trimmed).length;
  if (!length) return null;
  const kind = length >= EMAIL_MIN_CHARS ? 'email' : 'message';
  const model = MODELS[kind];
  const clipped = codePoints(trimmed).slice(0, model.max_chars ?? 3000).join('');
  return { ...decide(model, messageTokens(clipped)), model: kind, version: model.name };
}

export function pdfTokens(stats) {
  const out = new Set();
  const num = (v, def = -1) => (typeof v === 'number' && Number.isFinite(v) ? v : def);
  const pdfsizeKb = num(stats.pdfsizeKb);
  const pages = num(stats.pages);
  const isEncrypted = num(stats.isEncrypted, 0);
  const obj = num(stats.obj);
  const endobj = num(stats.endobj);
  const stream = num(stats.stream);
  const endstream = num(stats.endstream);
  const xref = num(stats.xref);
  const trailer = num(stats.trailer);
  const startxref = num(stats.startxref);
  const objstm = num(stats.objstm, 0);
  const js = num(stats.js, 0);
  const javascript = num(stats.javascript, 0);
  const aa = num(stats.aa, 0);
  const openaction = num(stats.openaction, 0);
  const acroform = num(stats.acroform, 0);
  const jbig2 = num(stats.jbig2, 0);
  const richmedia = num(stats.richmedia, 0);
  const launch = num(stats.launch, 0);
  const embeddedfile = num(stats.embeddedfile, 0);
  const xfa = num(stats.xfa, 0);

  if (pdfsizeKb >= 0) out.add('@size' + bucket(pdfsizeKb, [10, 30, 80, 250, 1000]));
  if (pages >= 0) out.add('@pages' + bucket(pages, [0, 1, 2, 5, 15]));
  if (isEncrypted > 0) out.add('@encrypted');
  if (obj >= 0) out.add('@obj' + bucket(obj, [10, 25, 60, 150, 500]));
  if (stream >= 0) out.add('@stream' + bucket(stream, [2, 6, 15, 40, 150]));
  if (obj >= 0 && endobj >= 0 && Math.abs(obj - endobj) > 1) out.add('@obj_mismatch');
  if (stream >= 0 && endstream >= 0 && Math.abs(stream - endstream) > 1) out.add('@stream_mismatch');
  if (xref === 0) out.add('@no_xref');
  if (trailer === 0) out.add('@no_trailer');
  if (startxref === 0) out.add('@no_startxref');
  if (objstm > 0) out.add('@objstm');
  if (js > 0 || javascript > 0) out.add('@js');
  if (js + Math.max(javascript, 0) > 1) out.add('@js_multi');
  if (aa > 0) out.add('@aa');
  if (openaction > 0) out.add('@openaction');
  if (acroform > 0) out.add('@acroform');
  if (jbig2 > 0) out.add('@jbig2');
  if (richmedia > 0) out.add('@richmedia');
  if (launch > 0) out.add('@launch');
  if (embeddedfile > 0) out.add('@embedded');
  if (xfa > 0) out.add('@xfa');
  return out;
}

export function extractPdfStats(bytes, pages = -1) {
  const raw = new TextDecoder('latin1').decode(bytes);
  const count = (re) => (raw.match(re) || []).length;
  return {
    pdfsizeKb: bytes.byteLength / 1024,
    pages,
    isEncrypted: count(/\/Encrypt\b/g),
    obj: count(/\b\d+\s+\d+\s+obj\b/g),
    endobj: count(/\bendobj\b/g),
    stream: count(/\bstream\b/g),
    endstream: count(/\bendstream\b/g),
    xref: count(/\bxref\b/g),
    trailer: count(/\btrailer\b/g),
    startxref: count(/\bstartxref\b/g),
    objstm: count(/\/ObjStm\b/g),
    js: count(/\/JS\b/g),
    javascript: count(/\/JavaScript\b/g),
    aa: count(/\/AA\b/g),
    openaction: count(/\/OpenAction\b/g),
    acroform: count(/\/AcroForm\b/gi),
    jbig2: count(/\/JBIG2Decode\b/g),
    richmedia: count(/\/RichMedia\b/g),
    launch: count(/\/Launch\b/gi),
    embeddedfile: count(/\/EmbeddedFile\b/g),
    xfa: count(/\/XFA\b/g),
  };
}

export function pdfFeatures(stats) {
  if (!stats || typeof stats !== 'object') return null;
  const features = MODELS.pdf.feature_names.map((name) => stats[name]);
  if (features.some((value) => typeof value !== 'number' || !Number.isFinite(value))) return null;
  return features;
}

function scorePdfGbdt(model, features) {
  let score = model.init_logit;
  for (const tree of model.trees) {
    let nodeIndex = 0;
    let steps = 0;
    while (steps++ <= tree.length) {
      const node = tree[nodeIndex];
      if (!Array.isArray(node) || node.length !== 5) throw new Error('Invalid PDF GBDT tree node.');
      const [featureIndex, threshold, leftIndex, rightIndex, value] = node;
      if (featureIndex < 0) {
        score += model.learning_rate * value;
        break;
      }
      if (!Number.isInteger(featureIndex) || featureIndex >= features.length ||
          !Number.isInteger(leftIndex) || !Number.isInteger(rightIndex)) {
        throw new Error('Invalid PDF GBDT feature or child index.');
      }
      nodeIndex = features[featureIndex] <= threshold ? leftIndex : rightIndex;
      if (nodeIndex < 0 || nodeIndex >= tree.length) throw new Error('PDF GBDT child index is out of range.');
      if (steps === tree.length) throw new Error('PDF GBDT tree traversal exceeded its node bound.');
    }
  }
  const band = score >= model.thresholds.high ? 'high' : score >= model.thresholds.elevated ? 'elevated' : 'low';
  return { score, band };
}

export function scorePdf(stats) {
  const features = pdfFeatures(stats);
  if (!features) return null;
  return { ...scorePdfGbdt(MODELS.pdf, features), model: 'pdf', version: MODELS.pdf.name };
}

export function imageTokens(stats) {
  const out = new Set();
  if (!stats || typeof stats !== 'object') return out;
  const { width, height, elaMean, elaStd, elaHighRatio, lapMean, lapStd, flatRatio, satMean } = stats;
  const finiteIn = (value, min, max) => typeof value === 'number' && Number.isFinite(value) && value >= min && value <= max;
  if (!Number.isSafeInteger(width) || width < 1 || !Number.isSafeInteger(height) || height < 1 || width * height > 40_000_000 ||
      !finiteIn(elaMean, 0, 255) || !finiteIn(elaStd, 0, 255) || !finiteIn(elaHighRatio, 0, 1) ||
      !finiteIn(lapMean, 0, 1020) || !finiteIn(lapStd, 0, 1020) || !finiteIn(flatRatio, 0, 1) || !finiteIn(satMean, 0, 1)) return out;
  out.add('@ela_m' + bucket(elaMean, [2.0, 4.5, 8.0, 14.0]));
  out.add('@ela_s' + bucket(elaStd, [2.5, 5.0, 9.0, 15.0]));
  out.add('@ela_h' + bucket(elaHighRatio, [0.01, 0.05, 0.15, 0.35]));
  out.add('@lap_m' + bucket(lapMean, [6.0, 14.0, 26.0, 45.0]));
  out.add('@lap_s' + bucket(lapStd, [8.0, 18.0, 32.0, 55.0]));
  out.add('@flat' + bucket(flatRatio, [0.05, 0.18, 0.40, 0.70]));
  out.add('@sat' + bucket(satMean, [0.15, 0.30, 0.50, 0.72]));
  if (width > 0 && width === height) out.add('@square');
  if ([512, 768, 1024, 1536, 2048].includes(width) || [512, 768, 1024, 1536, 2048].includes(height)) out.add('@pow2_dim');
  if (Math.max(width, height) >= 1600) out.add('@high_res');
  else if (Math.max(width, height) > 0 && Math.max(width, height) <= 600) out.add('@low_res');
  return out;
}

export function scoreImage(_stats) {
  // No image model is shipped: the previous artifact's dataset provenance and licence
  // were not documented. Keep the image workflow limited to deterministic measurements
  // until a licensed, source-held-out candidate passes the promotion gate.
  return null;
}

export function modelSummary() {
  return ['url', 'url_full', 'message', 'email', 'pdf'].map((k) => ({
    name: MODELS[k].name, trained_on: MODELS[k].training.phishing_source || MODELS[k].training.source,
    test_roc_auc: Number(MODELS[k].metrics.test_roc_auc.toFixed(3)),
    recall_at_high: Number(MODELS[k].metrics.at_high_threshold.recall.toFixed(3)),
    false_positive_rate_at_high: Number(MODELS[k].metrics.at_high_threshold.false_positive_rate.toFixed(4)),
  }));
}
