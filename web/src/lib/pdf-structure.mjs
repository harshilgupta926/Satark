// PDFiD-style structural inspection of untrusted PDF bytes.
//
// `pdfidCounts` is a port of the keyword-counting loop in pdfid.py 0.2.10 by Didier Stevens
// (public domain, https://DidierStevens.com). It counts the same keywords the same way, including
// hex-obfuscated names such as /J#61vaScript, which are counted and also reported separately.
//
// `inspectPdfActions` lists /URI and /Launch targets and pulls JavaScript text out of /JS entries,
// including Flate-compressed streams and objects packed inside /ObjStm. Nothing here renders, opens,
// fetches or runs anything from the document: script text is returned as inert, escaped text.
//
// Neither the counts nor the lists are fed to the trained PDF model; that model keeps its own
// features in learned-models.mjs.

import { inspectUrl } from './url-inspection.mjs';

export const PDFID_KEYWORDS = Object.freeze([
  'obj', 'endobj', 'stream', 'endstream', 'xref', 'trailer', 'startxref', '/Page', '/Encrypt', '/ObjStm',
  '/JS', '/JavaScript', '/AA', '/OpenAction', '/AcroForm', '/JBIG2Decode', '/RichMedia', '/Launch',
  '/EmbeddedFile', '/XFA',
]);
export const COLORS_KEYWORD = '/Colors > 2^24';

export const PDF_STRUCTURE_LIMITS = Object.freeze({
  maxBytes: 15 * 1024 * 1024,
  maxObjects: 10_000,
  maxObjectStreams: 50,
  maxObjectsPerStream: 2_000,
  maxInflateBytes: 2 * 1024 * 1024,
  maxTotalInflateBytes: 16 * 1024 * 1024,
  maxParseDepth: 32,
  maxUris: 25,
  maxLaunches: 10,
  maxScripts: 10,
  maxUriChars: 2_048,
  maxLaunchChars: 512,
  maxScriptChars: 4_000,
});

const isAlnum = (b) => (b >= 0x30 && b <= 0x39) || (b >= 0x41 && b <= 0x5a) || (b >= 0x61 && b <= 0x7a);
const isHexDigit = (b) => (b >= 0x30 && b <= 0x39) || (b >= 0x41 && b <= 0x46) || (b >= 0x61 && b <= 0x66);
const hexValue = (b) => (b <= 0x39 ? b - 0x30 : (b | 0x20) - 0x57);

function toBytes(input) {
  if (input instanceof Uint8Array) return input;
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  if (ArrayBuffer.isView(input)) return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  throw new TypeError('PDF bytes must be a Uint8Array or ArrayBuffer.');
}

/**
 * Count PDFiD keywords in raw PDF bytes, following pdfid.py 0.2.10.
 * Returns { isPdf, header, error, keywords: [{ name, count, obfuscated }] } with the 20 pdfid
 * keywords in pdfid order followed by '/Colors > 2^24' (which pdfid does not split by obfuscation).
 */
export function pdfidCounts(input) {
  const bytes = toBytes(input);
  const counts = new Map(PDFID_KEYWORDS.map((name) => [name, [0, 0]]));
  let colors = 0;
  const report = (isPdf, header, error = false) => ({
    isPdf,
    header,
    error,
    keywords: [
      ...PDFID_KEYWORDS.map((name) => ({ name, count: counts.get(name)[0], obfuscated: counts.get(name)[1] })),
      { name: COLORS_KEYWORD, count: colors, obfuscated: 0 },
    ],
  });

  // pdfid looks for "%PDF" in the first 1024 bytes only and skips everything before the end of that line.
  const headLength = Math.min(bytes.length, 1024);
  let index = -1;
  for (let i = 0; i + 3 < headLength; i++) {
    if (bytes[i] === 0x25 && bytes[i + 1] === 0x50 && bytes[i + 2] === 0x44 && bytes[i + 3] === 0x46) { index = i; break; }
  }
  if (index < 0) return report(false, null);
  let start = -1;
  for (let i = index + 4; i < index + 14; i++) {
    if (i >= headLength) return report(true, null, true); // pdfid raises here and reports an error with no counts
    start = i;
    if (bytes[i] === 0x0a || bytes[i] === 0x0d) break;
  }
  let header = '';
  for (let i = index; i < start && header.length < 10; i++) header += String.fromCharCode(bytes[i]);

  let word = '';
  let hexcode = false;
  let slash = false;
  let lastName = '';
  const flush = () => {
    if (word !== '') {
      const entry = counts.get((slash ? '/' : '') + word);
      if (entry) {
        entry[0] += 1;
        if (hexcode) entry[1] += 1;
      }
      if (slash) lastName = '/' + word;
    }
    word = '';
    hexcode = false;
  };

  const n = bytes.length;
  for (let i = start; i < n; i++) {
    const b = bytes[i];
    if (isAlnum(b)) {
      if (word.length < 256) word += String.fromCharCode(b);
      else word += '\u0000'; // keeps over-long words from matching any keyword without growing without bound
    } else if (slash && b === 0x23) {
      if (i + 2 < n && isHexDigit(bytes[i + 1]) && isHexDigit(bytes[i + 2])) {
        word += String.fromCharCode(hexValue(bytes[i + 1]) * 16 + hexValue(bytes[i + 2]));
        hexcode = true;
        i += 2;
      } else {
        flush(); // pdfid drops the '#' and keeps the slash state
      }
    } else {
      if (lastName === '/Colors' && /^[0-9]+$/.test(word) && Number(word) > 2 ** 24) colors += 1;
      flush();
      slash = b === 0x2f;
    }
  }
  flush();
  return report(true, header);
}

// ---------------------------------------------------------------------------------------------
// Minimal object parser for action extraction.

const WHITESPACE = new Set([0x00, 0x09, 0x0a, 0x0c, 0x0d, 0x20]);
const DELIMITERS = new Set([0x28, 0x29, 0x3c, 0x3e, 0x5b, 0x5d, 0x7b, 0x7d, 0x2f, 0x25]);

class Ref { constructor(num, gen) { this.num = num; this.gen = gen; } }
class Name { constructor(value) { this.value = value; } }
class PdfString { constructor(bytes) { this.bytes = bytes; } }

function latin1(bytes, start = 0, end = bytes.length) {
  let out = '';
  for (let i = start; i < end; i += 32_768) out += String.fromCharCode.apply(null, bytes.subarray(i, Math.min(end, i + 32_768)));
  return out;
}

function decodePdfText(bytes) {
  if (bytes.length >= 2 && bytes[0] === 0xfe && bytes[1] === 0xff) {
    try { return new TextDecoder('utf-16be').decode(bytes.subarray(2)); } catch { /* fall through */ }
  }
  if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
    return new TextDecoder('utf-8').decode(bytes.subarray(3));
  }
  return latin1(bytes);
}

class Parser {
  constructor(bytes, pos, end) {
    this.b = bytes;
    this.pos = pos;
    this.end = end;
  }

  skip() {
    const b = this.b;
    while (this.pos < this.end) {
      const c = b[this.pos];
      if (WHITESPACE.has(c)) this.pos++;
      else if (c === 0x25) { while (this.pos < this.end && b[this.pos] !== 0x0a && b[this.pos] !== 0x0d) this.pos++; }
      else break;
    }
  }

  regular() {
    const from = this.pos;
    while (this.pos < this.end && !WHITESPACE.has(this.b[this.pos]) && !DELIMITERS.has(this.b[this.pos])) this.pos++;
    return latin1(this.b, from, this.pos);
  }

  name() {
    this.pos++; // '/'
    const raw = this.regular();
    return new Name(raw.replace(/#([0-9a-fA-F]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16))));
  }

  literal() {
    const b = this.b;
    const out = [];
    let depth = 1;
    this.pos++;
    while (this.pos < this.end) {
      const c = b[this.pos++];
      if (c === 0x5c) {
        if (this.pos >= this.end) break;
        const e = b[this.pos++];
        const map = { 0x6e: 0x0a, 0x72: 0x0d, 0x74: 0x09, 0x62: 0x08, 0x66: 0x0c, 0x28: 0x28, 0x29: 0x29, 0x5c: 0x5c };
        if (e in map) out.push(map[e]);
        else if (e >= 0x30 && e <= 0x37) {
          let v = e - 0x30;
          for (let k = 0; k < 2 && this.pos < this.end && b[this.pos] >= 0x30 && b[this.pos] <= 0x37; k++) v = v * 8 + (b[this.pos++] - 0x30);
          out.push(v & 0xff);
        } else if (e === 0x0d) { if (b[this.pos] === 0x0a) this.pos++; }
        else if (e !== 0x0a) out.push(e);
      } else if (c === 0x28) { depth++; out.push(c); }
      else if (c === 0x29) { if (--depth === 0) break; out.push(c); }
      else out.push(c);
    }
    return new PdfString(Uint8Array.from(out));
  }

  hexString() {
    const b = this.b;
    const out = [];
    let high = -1;
    this.pos++;
    while (this.pos < this.end) {
      const c = b[this.pos++];
      if (c === 0x3e) break;
      if (!isHexDigit(c)) continue;
      if (high < 0) high = hexValue(c);
      else { out.push(high * 16 + hexValue(c)); high = -1; }
    }
    if (high >= 0) out.push(high * 16);
    return new PdfString(Uint8Array.from(out));
  }

  value(depth = 0) {
    this.skip();
    if (this.pos >= this.end || depth > PDF_STRUCTURE_LIMITS.maxParseDepth) return null;
    const b = this.b;
    const c = b[this.pos];
    if (c === 0x2f) return this.name();
    if (c === 0x28) return this.literal();
    if (c === 0x3c && b[this.pos + 1] === 0x3c) {
      this.pos += 2;
      const dict = new Map();
      for (;;) {
        this.skip();
        if (this.pos >= this.end) break;
        if (b[this.pos] === 0x3e && b[this.pos + 1] === 0x3e) { this.pos += 2; break; }
        if (b[this.pos] !== 0x2f) { // malformed: skip one token so parsing always advances
          const before = this.pos;
          this.value(depth + 1);
          if (this.pos === before) this.pos++;
          continue;
        }
        const key = this.name().value;
        const val = this.value(depth + 1);
        if (!dict.has(key)) dict.set(key, val);
      }
      return dict;
    }
    if (c === 0x3c) return this.hexString();
    if (c === 0x5b) {
      this.pos++;
      const arr = [];
      for (;;) {
        this.skip();
        if (this.pos >= this.end) break;
        if (b[this.pos] === 0x5d) { this.pos++; break; }
        const before = this.pos;
        arr.push(this.value(depth + 1));
        if (this.pos === before) this.pos++;
      }
      return arr;
    }
    if (DELIMITERS.has(c)) { this.pos++; return null; }
    const token = this.regular();
    if (/^[+-]?\d+$/.test(token)) {
      // Look ahead for "gen R".
      const save = this.pos;
      this.skip();
      const gen = this.regular();
      if (/^\d+$/.test(gen)) {
        this.skip();
        if (this.b[this.pos] === 0x52 && (this.pos + 1 >= this.end || WHITESPACE.has(b[this.pos + 1]) || DELIMITERS.has(b[this.pos + 1]))) {
          this.pos++;
          return new Ref(Number(token), Number(gen));
        }
      }
      this.pos = save;
      return Number(token);
    }
    if (/^[+-]?(?:\d+\.\d*|\.\d+)$/.test(token)) return Number(token);
    if (token === 'true') return true;
    if (token === 'false') return false;
    return null;
  }
}

function indexOfBytes(bytes, needle, from, end = bytes.length) {
  const first = needle.charCodeAt(0);
  outer: for (let i = from; i <= end - needle.length; i++) {
    if (bytes[i] !== first) continue;
    for (let k = 1; k < needle.length; k++) if (bytes[i + k] !== needle.charCodeAt(k)) continue outer;
    return i;
  }
  return -1;
}

/** Find "N G obj" headers in the raw bytes, bounded by maxObjects. */
function scanObjects(bytes, limits) {
  const objects = new Map();
  const text = latin1(bytes);
  const header = /(\d{1,10})[\x00\t\n\f\r ]+(\d{1,5})[\x00\t\n\f\r ]+obj(?![A-Za-z0-9])/g;
  let match;
  let seen = 0;
  let capped = false;
  while ((match = header.exec(text))) {
    if (match.index > 0 && /[0-9]/.test(text[match.index - 1])) continue;
    if (seen >= limits.maxObjects) { capped = true; break; }
    seen++;
    const bodyStart = match.index + match[0].length;
    const endobj = text.indexOf('endobj', bodyStart);
    const nextObj = endobj < 0 ? bytes.length : endobj;
    const parser = new Parser(bytes, bodyStart, nextObj);
    let value = null;
    try { value = parser.value(); } catch { value = null; }
    let stream = null;
    if (value instanceof Map) {
      parser.skip();
      if (text.startsWith('stream', parser.pos)) {
        let dataStart = parser.pos + 6;
        if (bytes[dataStart] === 0x0d) dataStart++;
        if (bytes[dataStart] === 0x0a) dataStart++;
        let dataEnd = -1;
        const length = value.get('Length');
        if (typeof length === 'number' && Number.isInteger(length) && length >= 0 && dataStart + length <= bytes.length) {
          const tail = text.slice(dataStart + length, dataStart + length + 32);
          if (/^[\x00\t\n\f\r ]*endstream/.test(tail)) dataEnd = dataStart + length;
        }
        if (dataEnd < 0) {
          const found = indexOfBytes(bytes, 'endstream', dataStart);
          dataEnd = found < 0 ? bytes.length : found;
          while (dataEnd > dataStart && (bytes[dataEnd - 1] === 0x0a || bytes[dataEnd - 1] === 0x0d)) dataEnd--;
        }
        stream = { dict: value, data: bytes.subarray(dataStart, dataEnd) };
        // Skip past this stream so text inside it is not taken for object headers.
        const after = indexOfBytes(bytes, 'endstream', dataEnd);
        if (after > 0) header.lastIndex = Math.max(header.lastIndex, after);
      }
    }
    const num = Number(match[1]);
    // Later definitions win, as in an incremental update.
    objects.set(num, { num, value, stream });
  }
  return { objects, capped, scanned: seen };
}

function filterNames(dict) {
  const filter = dict.get('Filter');
  const list = Array.isArray(filter) ? filter : filter ? [filter] : [];
  return list.map((item) => (item instanceof Name ? item.value : '?'));
}

async function inflate(data, cap) {
  if (typeof DecompressionStream !== 'function') return { bytes: null, note: 'inflate unavailable in this browser' };
  const chunks = [];
  let total = 0;
  let truncated = false;
  let damaged = false;
  const reader = new Blob([data]).stream().pipeThrough(new DecompressionStream('deflate')).getReader();
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      const room = cap - total;
      if (value.length > room) {
        chunks.push(value.subarray(0, room));
        total += room;
        truncated = true;
        break;
      }
      chunks.push(value);
      total += value.length;
    }
  } catch {
    damaged = true; // keep what was decoded before the error (trailing junk is common)
  }
  reader.cancel().catch(() => undefined);
  const out = new Uint8Array(total);
  let at = 0;
  for (const chunk of chunks) { out.set(chunk, at); at += chunk.length; }
  return { bytes: out, truncated, note: damaged ? 'compressed data was damaged; showing what decoded' : '' };
}

function asciiHexDecode(data, cap) {
  const out = new Uint8Array(Math.min(cap, Math.ceil(data.length / 2)));
  let length = 0;
  let high = -1;
  for (let i = 0; i < data.length && length < out.length; i++) {
    const c = data[i];
    if (c === 0x3e) break;
    if (!isHexDigit(c)) continue;
    if (high < 0) high = hexValue(c);
    else { out[length++] = high * 16 + hexValue(c); high = -1; }
  }
  if (high >= 0 && length < out.length) out[length++] = high * 16;
  return out.subarray(0, length);
}

/** Decode a stream through Flate/ASCIIHex filters within the inflate budget. */
async function decodeStream(stream, budget) {
  let data = stream.data;
  let truncated = false;
  const notes = [];
  for (const filter of filterNames(stream.dict)) {
    if (filter === 'FlateDecode' || filter === 'Fl') {
      const parms = stream.dict.get('DecodeParms');
      if (parms instanceof Map && typeof parms.get('Predictor') === 'number' && parms.get('Predictor') > 1) {
        return { bytes: null, note: 'uses a predictor; not decoded' };
      }
      const cap = Math.min(PDF_STRUCTURE_LIMITS.maxInflateBytes, budget.remaining);
      if (cap <= 0) return { bytes: null, note: 'decompression limit reached; not decoded' };
      const result = await inflate(data, cap);
      if (!result.bytes) return result;
      budget.remaining -= result.bytes.length;
      data = result.bytes;
      truncated ||= result.truncated;
      if (result.note) notes.push(result.note);
    } else if (filter === 'ASCIIHexDecode' || filter === 'AHx') {
      data = asciiHexDecode(data, PDF_STRUCTURE_LIMITS.maxInflateBytes);
    } else {
      return { bytes: null, note: 'encoded with ' + filter + '; not decoded' };
    }
  }
  return { bytes: data, truncated, note: notes.join('; ') };
}

/** Expand /ObjStm object streams so actions hidden inside them are found too. */
async function expandObjectStreams(objects, budget, limits) {
  let expanded = 0;
  let capped = false;
  for (const entry of [...objects.values()]) {
    if (!entry.stream) continue;
    const type = entry.stream.dict.get('Type');
    if (!(type instanceof Name) || type.value !== 'ObjStm') continue;
    if (expanded >= limits.maxObjectStreams) { capped = true; break; }
    expanded++;
    const decoded = await decodeStream(entry.stream, budget);
    if (!decoded.bytes) continue;
    const count = entry.stream.dict.get('N');
    const first = entry.stream.dict.get('First');
    if (typeof count !== 'number' || typeof first !== 'number' || first < 0 || first > decoded.bytes.length) continue;
    const headerParser = new Parser(decoded.bytes, 0, first);
    const pairs = [];
    for (let i = 0; i < Math.min(count, limits.maxObjectsPerStream); i++) {
      const num = headerParser.value();
      const offset = headerParser.value();
      if (typeof num !== 'number' || typeof offset !== 'number') break;
      pairs.push([num, offset]);
    }
    for (let i = 0; i < pairs.length; i++) {
      const [num, offset] = pairs[i];
      const start = first + offset;
      const end = i + 1 < pairs.length ? first + pairs[i + 1][1] : decoded.bytes.length;
      if (start < first || start > decoded.bytes.length || end < start) continue;
      if (objects.has(num)) continue;
      let value = null;
      try { value = new Parser(decoded.bytes, start, Math.min(end, decoded.bytes.length)).value(); } catch { value = null; }
      objects.set(num, { num, value, stream: null, inObjectStream: entry.num });
    }
  }
  return { expanded, capped };
}

/** Make untrusted text safe to show as plain text: control and bidi characters become visible escapes. */
export function escapeForDisplay(text, maxChars) {
  const value = String(text ?? '');
  const clipped = value.length > maxChars ? value.slice(0, maxChars) : value;
  const escaped = clipped.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff]/g,
    (ch) => '\\u' + ch.charCodeAt(0).toString(16).padStart(4, '0'));
  return { text: escaped, truncated: value.length > maxChars };
}

function resolve(value, objects, hops = 0) {
  if (value instanceof Ref && hops < 8) {
    const target = objects.get(value.num);
    if (!target) return null;
    if (target.stream) return { stream: target.stream, num: target.num };
    return resolve(target.value, objects, hops + 1);
  }
  return value;
}

function textOf(value, objects) {
  const resolved = resolve(value, objects);
  if (resolved instanceof PdfString) return decodePdfText(resolved.bytes);
  if (resolved instanceof Name) return resolved.value;
  return null;
}

function launchTargets(dict, objects) {
  const found = [];
  const add = (label, value) => {
    const text = textOf(value, objects);
    if (text) found.push({ label, text });
  };
  const fileSpec = (label, value) => {
    const resolved = resolve(value, objects);
    if (resolved instanceof Map) {
      if (resolved.has('UF')) add(label, resolved.get('UF'));
      else if (resolved.has('F')) add(label, resolved.get('F'));
    } else add(label, value);
  };
  if (dict.has('F')) fileSpec('File', dict.get('F'));
  for (const platform of ['Win', 'Mac', 'Unix']) {
    const params = resolve(dict.get(platform), objects);
    if (!(params instanceof Map)) continue;
    if (params.has('F')) fileSpec(platform + ' file', params.get('F'));
    if (params.has('P')) add(platform + ' parameters', params.get('P'));
    if (params.has('D')) add(platform + ' folder', params.get('D'));
  }
  return found;
}

function* walkDicts(value, depth = 0) {
  if (depth > PDF_STRUCTURE_LIMITS.maxParseDepth) return;
  if (value instanceof Map) {
    yield value;
    for (const child of value.values()) yield* walkDicts(child, depth + 1);
  } else if (Array.isArray(value)) {
    for (const child of value) yield* walkDicts(child, depth + 1);
  }
}

function checkUri(uri) {
  const result = inspectUrl(uri);
  if (!result.ok) return { ok: false, summary: result.error, findings: [] };
  return {
    ok: true,
    summary: result.summary,
    findings: result.findings.map(({ severity, title }) => ({ severity, title })),
  };
}

/**
 * List /URI targets (each run through the local URL check), /Launch targets and /JS script text.
 * Everything is bounded by PDF_STRUCTURE_LIMITS; `limited` names any limit that was reached.
 */
export async function inspectPdfActions(input) {
  const limits = PDF_STRUCTURE_LIMITS;
  const bytes = toBytes(input);
  const limited = new Set();
  if (bytes.length > limits.maxBytes) {
    return { uris: [], launches: [], scripts: [], objectsScanned: 0, objectStreams: 0, limited: ['file size'] };
  }
  const { objects, capped, scanned } = scanObjects(bytes, limits);
  if (capped) limited.add('objects');
  const budget = { remaining: limits.maxTotalInflateBytes };
  const objStm = await expandObjectStreams(objects, budget, limits);
  if (objStm.capped) limited.add('object streams');

  const uris = [];
  const launches = [];
  const scripts = [];
  const seenUris = new Set();
  const seenScripts = new Set();

  for (const entry of objects.values()) {
    const roots = [entry.value];
    if (entry.stream) roots.push(entry.stream.dict);
    for (const root of roots) {
      for (const dict of walkDicts(root)) {
        const type = dict.get('S');
        const subtype = type instanceof Name ? type.value : '';

        if (dict.has('URI') && (subtype === 'URI' || !subtype)) {
          const uri = textOf(dict.get('URI'), objects);
          if (uri !== null && !seenUris.has(uri)) {
            seenUris.add(uri);
            if (uris.length >= limits.maxUris) limited.add('links');
            else {
              const shown = escapeForDisplay(uri.trim(), limits.maxUriChars);
              uris.push({ object: entry.num, uri: shown.text, truncated: shown.truncated, check: checkUri(uri.trim().slice(0, 4096)) });
            }
          }
        }

        if (subtype === 'Launch') {
          if (launches.length >= limits.maxLaunches) limited.add('launch actions');
          else {
            const targets = launchTargets(dict, objects).map(({ label, text }) => {
              const shown = escapeForDisplay(text, limits.maxLaunchChars);
              return { label, text: shown.text, truncated: shown.truncated };
            });
            launches.push({ object: entry.num, targets });
          }
        }

        if (dict.has('JS')) {
          const raw = dict.get('JS');
          const key = raw instanceof Ref ? 'ref:' + raw.num : null;
          if (key && seenScripts.has(key)) continue;
          if (key) seenScripts.add(key);
          if (scripts.length >= limits.maxScripts) { limited.add('scripts'); continue; }
          const resolved = resolve(raw, objects);
          let text = null;
          let note = '';
          let truncated = false;
          let source = 'string';
          if (resolved instanceof PdfString) text = decodePdfText(resolved.bytes);
          else if (resolved && resolved.stream) {
            source = 'stream';
            const decoded = await decodeStream(resolved.stream, budget);
            note = decoded.note;
            truncated = Boolean(decoded.truncated);
            if (decoded.bytes) text = decodePdfText(decoded.bytes);
          } else note = 'script could not be located';
          const shown = text === null ? { text: '', truncated: false } : escapeForDisplay(text, limits.maxScriptChars);
          scripts.push({ object: entry.num, source, text: shown.text, truncated: truncated || shown.truncated, note });
        }
      }
    }
  }
  return {
    uris,
    launches,
    scripts,
    objectsScanned: scanned,
    objectStreams: objStm.expanded,
    limited: [...limited],
  };
}

/** Counts and action lists together. */
export async function inspectPdfStructure(input) {
  const bytes = toBytes(input);
  return { ...pdfidCounts(bytes), ...(await inspectPdfActions(bytes)) };
}
