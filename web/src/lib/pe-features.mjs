// Static EMBER2024 (thrember feature version 3) features for Windows PE files, computed in the browser.
// Port of ml/pe_features.py; tests/test_pe_feature_parity.py and web/tests/pe-model.test.mjs check that both
// produce the reference extractor's values. Files whose DOS/NT/optional headers are incomplete are not scored.

export const MAX_PE_BYTES = 64 * 1024 * 1024;
const WINDOW = 2048;
const STEP = 1024;

// pefile code -> thrember HeaderFileInfo._machine_types index (unknown codes map to 0).
const MACHINE_INDEX = new Map([
  [0x14c, 1], [0x162, 2], [0x166, 3], [0x168, 4], [0x169, 5], [0x184, 6], [0x1a2, 7], [0x1a3, 8], [0x1a4, 9],
  [0x1a6, 10], [0x1a8, 11], [0x1c0, 12], [0x1c2, 13], [0x1c4, 14], [0x1d3, 15], [0x1f0, 16], [0x1f1, 17],
  [0x200, 18], [0x266, 19], [0x284, 21], [0x366, 22], [0x466, 23], [0x520, 24], [0xcef, 25], [0xebc, 26],
  [0x5032, 27], [0x5064, 28], [0x5128, 29], [0x6232, 30], [0x6264, 31], [0x8664, 32], [0x9041, 33], [0xaa64, 34],
  [0xc0ee, 35],
]);
// pefile subsystem code -> thrember HeaderFileInfo._subsystem_types index.
const SUBSYSTEM_INDEX = new Map([[0, 0], [1, 1], [2, 2], [3, 3], [5, 4], [7, 5], [8, 6], [9, 7], [10, 8], [11, 9], [12, 10], [13, 11], [14, 12], [16, 13]]);
const DOS_OFFSETS = [0, 2, 4, 6, 8, 10, 12, 14, 16, 18, 20, 22, 24, 26, 0x24, 0x26];

// thrember StringExtractor._regexes in sorted-name order (the vector order). Literal patterns are tested with
// includes() (on lower-cased text when the Python pattern is IGNORECASE), which matches the same strings faster.
const lit = (needle) => (text) => text.includes(needle);
const ilit = (needle) => (_text, lower) => lower.includes(needle);
const rx = (re) => (text) => re.test(text);
export const STRING_PATTERNS = [
  ['.click(', (_t, lower) => lower.indexOf('click', 1) !== -1], ['/EmbeddedFile', lit('/EmbeddedFile')],
  ['/FlateDecode', lit('/FlateDecode')], ['/URI', lit('/URI')], ['/bin/', lit('/bin/')], ['/dev/', lit('/dev/')],
  ['/proc/', lit('/proc/')], ['/tmp/', lit('/tmp/')], ['/usr/', lit('/usr/')], ['<script', ilit('<script')],
  ['Invoke-Command', lit('Invoke-Command')], ['Invoke-Expression', lit('Invoke-Expression')],
  ['Start-process', lit('Start-process')], ['base64', ilit('base64')],
  ['base64string', rx(/ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+\//)],
  ['btc_wallet', rx(/[13][a-km-zA-HJ-NP-Z1-9]{25,34}/)], ['cache', ilit('cache')], ['certificate', ilit('certificate')],
  ['clipboard', ilit('clipboard')], ['command', ilit('command')], ['connect', ilit('connect')], ['cookie', ilit('cookie')],
  ['create', ilit('create')], ['crypt', lit('crypt')], ['debug', ilit('debug')], ['decode', ilit('decode')],
  ['delete', ilit('delete')], ['desktop', ilit('desktop')], ['directory', ilit('directory')], ['disk', ilit('disk')],
  ['dos_msg', lit('!This program ')], ['download', ilit('download')],
  ['email_addr', rx(/\b(?:[0-9A-Fa-f]{2}[:-]){5}(?:[0-9A-Fa-f]{2})\b/)], ['encode', ilit('encode')],
  ['enum', ilit('enum')], ['environment', ilit('environment')], ['exit', ilit('exit')], ['file', ilit('file')],
  ['file_path', rx(/\bC:\//)], ['ftp', ilit('ftp:')], ['get', ilit('get /')], ['hidden', ilit('hidden')],
  ['hostname', ilit('hostname')], ['html', ilit('html')], ['http', ilit('http/')], ['http://', ilit('http://')],
  ['https://', ilit('https://')], ['install', ilit('install')], ['internet', ilit('internet')],
  ['ipv4_addr', rx(/\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b/)],
  ['ipv6_addr', rx(/\b(?:[A-Fa-f0-9]{1,4}:){7}[A-Fa-f0-9]{1,4}\b|\b(?:[A-Fa-f0-9]{1,4}:){1,7}:\b|\b:[A-Fa-f0-9]{1,4}(?::[A-Fa-f0-9]{1,4}){1,6}\b/)],
  ['javascript', ilit('javascript')], ['keyboard', ilit('keyboard')],
  ['mac_addr', rx(/\b(?:[0-9A-Fa-f]{2}[:-]){5}(?:[0-9A-Fa-f]{2})\b/)], ['memory', ilit('memory')],
  ['module', ilit('module')], ['mutex', ilit('mutex')], ['onlick', ilit('onclick')], ['password', ilit('password')],
  ['post', ilit('post /')], ['powershell', ilit('powershell')], ['privilege', ilit('privilege')],
  ['process', ilit('process')], ['registry_key', rx(/\b(?:KHEY_|KHLM|HKCU)/)], ['remote', ilit('remote')],
  ['resource', ilit('resource')], ['security', ilit('security')], ['service', ilit('service')], ['shell', ilit('shell')],
  ['snapshot', ilit('snapshot')], ['system', ilit('system')], ['thread', ilit('thread')], ['token', ilit('token')],
  ['url', rx(/\b(?:http|https|ftp):\/\/[a-zA-Z0-9-._~:?#[\]@!$&'()*+,;=]+/)], ['useragent', ilit('user-agent')],
  ['wallet', ilit('wallet')], ['window', ilit('window')],
];

const OPTIONAL_FIELDS = 23;
export const FEATURE_DIM = 6 + 256 + 256 + 3 + 96 + 1 + STRING_PATTERNS.length + 6 + OPTIONAL_FIELDS + 16 + 11 + 17 + 30;

const u16 = (b, o) => b[o] | (b[o + 1] << 8);
const u32 = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
const u64 = (b, o) => u32(b, o + 4) * 2 ** 32 + u32(b, o);

function entropyOf(counts, total) {
  let h = 0;
  for (let i = 0; i < counts.length; i++) {
    if (counts[i]) { const p = counts[i] / total; h -= p * Math.log2(p); }
  }
  return h;
}

/** Header and data-directory values, or null unless DOS, NT and the full PE32/PE32+ optional header are present. */
export function parseHeaders(b) {
  if (b.length < 64 || b[0] !== 0x4d || b[1] !== 0x5a) return null;
  const lfanew = u32(b, 0x3c);
  if (lfanew + 4 > b.length || b[lfanew] !== 0x50 || b[lfanew + 1] !== 0x45 || b[lfanew + 2] !== 0 || b[lfanew + 3] !== 0) return null;
  const coff = lfanew + 4;
  const opt = coff + 20;
  if (opt + 2 > b.length) return null;
  const magic = u16(b, opt);
  if (magic !== 0x10b && magic !== 0x20b) return null;
  const plus = magic === 0x20b;
  const optSize = plus ? 112 : 96;
  if (opt + optSize > b.length) return null;
  const wide = plus ? 8 : 4;
  const word = (o) => (plus ? u64(b, o) : u32(b, o));
  const characteristics = u16(b, coff + 18);
  const dllCharacteristics = u16(b, opt + 70);
  const numberOfRvas = u32(b, opt + optSize - 4);
  const header = [
    u16(b, coff + 2), u32(b, coff + 12), u16(b, coff + 16), u32(b, coff + 8),
    MACHINE_INDEX.get(u16(b, coff)) ?? 0, SUBSYSTEM_INDEX.get(u16(b, opt + 68)) ?? 0,
    u16(b, opt + 44), u16(b, opt + 46), b[opt + 2], b[opt + 3], u16(b, opt + 40), u16(b, opt + 42),
    u16(b, opt + 48), u16(b, opt + 50), u32(b, opt + 4), u32(b, opt + 60), u32(b, opt + 56), u32(b, opt + 8),
    u32(b, opt + 12), word(opt + 72), word(opt + 72 + wide), word(opt + 72 + 2 * wide), word(opt + 72 + 3 * wide),
    u32(b, opt + 16), u32(b, opt + 20), plus ? u64(b, opt + 24) : u32(b, opt + 28), u32(b, opt + 32), u32(b, opt + 64),
    numberOfRvas,
  ];
  for (let i = 0; i < 16; i++) header.push((characteristics >> i) & 1);
  for (let i = 0; i < 11; i++) header.push((dllCharacteristics >> (i + 5)) & 1);
  for (const o of DOS_OFFSETS) header.push(u16(b, o));
  header.push(lfanew);
  // pefile reads at most 16 directories after the fixed optional header, zero-padding a short tail;
  // thrember then ignores the last directory it read.
  const dirs = [];
  let offset = opt + optSize;
  const count = Math.min(numberOfRvas & 0x7fffffff, 16);
  for (let i = 0; i < count; i++) {
    if (b.length - offset === 0) break;
    const entry = new Uint8Array(8);
    entry.set(b.subarray(offset, Math.min(offset + 8, b.length)));
    dirs.push([u32(entry, 4), u32(entry, 0)]);
    offset += 8;
  }
  const directories = new Array(30).fill(0);
  for (let i = 0; i < dirs.length - 1 && i < 15; i++) { directories[2 * i] = dirs[i][0]; directories[2 * i + 1] = dirs[i][1]; }
  return { header, directories };
}

export function byteEntropyHistogram(b) {
  const out = new Array(256).fill(0);
  const addWindow = (counts) => {
    let h = 0;
    for (let k = 0; k < 16; k++) if (counts[k]) { const p = counts[k] / WINDOW; h -= p * Math.log2(p); }
    const bin = Math.min(Math.trunc(h * 2 * 2), 15) * 16;
    for (let k = 0; k < 16; k++) out[bin + k] += counts[k];
  };
  if (b.length < WINDOW) {
    const counts = new Array(16).fill(0);
    for (let i = 0; i < b.length; i++) counts[b[i] >> 4]++;
    addWindow(counts);
    return out;
  }
  // Every window is two adjacent 1024-byte blocks, so count nibbles per block once.
  const windows = Math.floor((b.length - WINDOW) / STEP) + 1;
  const blocks = new Uint32Array((windows + 1) * 16);
  for (let block = 0; block <= windows; block++) {
    const base = block * 16;
    const end = block * STEP + STEP;
    for (let i = block * STEP; i < end; i++) blocks[base + (b[i] >> 4)]++;
  }
  const counts = new Array(16);
  for (let w = 0; w < windows; w++) {
    for (let k = 0; k < 16; k++) counts[k] = blocks[w * 16 + k] + blocks[(w + 1) * 16 + k];
    addWindow(counts);
  }
  return out;
}

const LATIN1 = new TextDecoder('latin1');

/** EMBER string statistics over every run of five or more bytes in 0x20-0x7f. */
export function stringFeatures(b) {
  const dist = new Uint32Array(96);
  const matches = new Array(STRING_PATTERNS.length).fill(0);
  const tests = STRING_PATTERNS.map((entry) => entry[1]);
  let numstrings = 0; let totalLength = 0;
  const n = b.length;
  let i = 0;
  while (i < n) {
    if (b[i] < 0x20 || b[i] > 0x7f) { i++; continue; }
    const start = i;
    while (i < n && b[i] >= 0x20 && b[i] <= 0x7f) dist[b[i++] - 0x20]++;
    if (i - start < 5) {
      for (let j = start; j < i; j++) dist[b[j] - 0x20]--;
      continue;
    }
    numstrings++; totalLength += i - start;
    const text = LATIN1.decode(b.subarray(start, i));
    const lower = text.toLowerCase();
    for (let p = 0; p < tests.length; p++) if (tests[p](text, lower)) matches[p]++;
  }
  const counts = Array.from(dist);
  const printables = counts.reduce((a, c) => a + c, 0);
  return {
    numstrings, avlength: numstrings ? totalLength / numstrings : 0, printabledist: counts, printables,
    entropy: printables ? entropyOf(counts, printables) : 0, matches,
  };
}

/** Float32 feature vector in ml/pe_features.py FEATURE_NAMES order, or null if the file is not a scoreable PE. */
export function peFeatureVector(input) {
  const b = input instanceof Uint8Array ? input : new Uint8Array(input);
  if (b.length > MAX_PE_BYTES) return null;
  const parsed = parseHeaders(b);
  if (!parsed) return null;
  const histogram = new Array(256).fill(0);
  for (let i = 0; i < b.length; i++) histogram[b[i]]++;
  const out = [b.length, entropyOf(histogram, b.length), b[0], b[1], b[2], b[3]];
  for (const c of histogram) out.push(c / b.length);
  const be = byteEntropyHistogram(b);
  const beTotal = be.reduce((a, c) => a + c, 0);
  for (const c of be) out.push(beTotal ? c / beTotal : 0);
  const s = stringFeatures(b);
  const divisor = s.printables > 0 ? s.printables : 1;
  out.push(s.numstrings, s.avlength, s.printables);
  for (const c of s.printabledist) out.push(c / divisor);
  out.push(s.entropy, ...s.matches, ...parsed.header, ...parsed.directories);
  if (out.length !== FEATURE_DIM) throw new Error(`PE feature vector has ${out.length} values, expected ${FEATURE_DIM}.`);
  return Float32Array.from(out);
}
