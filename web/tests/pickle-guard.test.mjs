import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { deflateRawSync } from 'node:zlib';
import { inspectPickleFile, classifyImport, readZipDirectory, PICKLE_LIMITS } from '../src/lib/pickle-guard.mjs';

// Fixtures are built by tests/fixtures/pickle/build_fixtures.py by serialising only. Nothing here loads them.
const FIXTURES = new URL('./fixtures/pickle/', import.meta.url);
const manifest = JSON.parse(readFileSync(new URL('manifest.json', FIXTURES), 'utf8'));
const load = file => new Uint8Array(readFileSync(new URL(file, FIXTURES)));
const enc = s => Uint8Array.from(s, c => c.charCodeAt(0) & 255);
const codes = r => r.findings.map(f => f.code);

function checkExpectation(r, expect) {
  assert.equal(r.kind, expect.kind ?? null);
  for (const f of r.findings) {
    assert.deepEqual(Object.keys(f).sort(), ['code', 'detail', 'severity']);
    assert.ok(['high', 'medium', 'low', 'info'].includes(f.severity));
    assert.ok(f.detail.length > 10);
  }
  if (expect.kind == null) { assert.deepEqual(r.findings, []); return; }
  const d = r.details;
  assert.equal(d.executed, false);
  for (const c of expect.codes ?? []) assert.ok(codes(r).includes(c), `${c} missing: ${JSON.stringify(r.findings)}`);
  for (const c of expect.absent ?? []) assert.ok(!codes(r).includes(c), `${c} unexpected`);
  if (expect.clean) {
    assert.deepEqual(codes(r).filter(c => c !== 'PICKLE_FILE'), [], JSON.stringify(r.findings));
    assert.equal(d.contains_pickle, true);
  }
  const dangerous = new Set(d.imports.filter(i => i.risk === 'dangerous').map(i => i.full));
  if (expect.dangerous_any) assert.ok(expect.dangerous_any.some(n => dangerous.has(n)), [...dangerous].join(','));
  for (const n of expect.dangerous_all ?? []) assert.ok(dangerous.has(n), n);
  if ('hidden_imports' in expect) assert.equal(d.hidden_imports, expect.hidden_imports);
  for (const [code, sev] of Object.entries(expect.severity ?? {})) {
    assert.ok(r.findings.some(f => f.code === code && f.severity === sev), `${code} not ${sev}`);
  }
  if (expect.no_pickle) assert.equal(d.contains_pickle, false);
  if ('container_verified' in expect) assert.equal(d.container_verified, expect.container_verified);
}

test('fixture manifest is present and broad', () => {
  assert.ok(manifest.length >= 40);
});

for (const c of manifest) {
  test(`fixture ${c.name}`, async () => {
    const expect = c.expect.js ?? c.expect;
    checkExpectation(await inspectPickleFile(load(c.file), c.filename), expect);
  });
}

test('accepts an ArrayBuffer as well as a Uint8Array', async () => {
  const bytes = load('os_system_p4.bin');
  const r = await inspectPickleFile(bytes.slice().buffer, 'model.pkl');
  assert.ok(codes(r).includes('PICKLE_DANGEROUS_IMPORT'));
});

test('opcode counts and protocol are reported for a REDUCE payload', async () => {
  const r = await inspectPickleFile(load('os_system_p2.bin'), 'model.pkl');
  assert.equal(r.details.protocol, 2);
  assert.equal(r.details.opcode_counts.REDUCE, 1);
  assert.equal(r.details.opcode_counts.GLOBAL, 1);
});

test('hand-written torch ZIP with a deflated data.pkl is inflated and checked', async () => {
  const evil = enc('\x80\x02cposix\nsystem\nq\x00X\x09\x00\x00\x00echo testq\x01\x85q\x02Rq\x03.');
  const comp = deflateRawSync(evil);
  const name = enc('ckpt/data.pkl');
  const local = new Uint8Array(30 + name.length + comp.length);
  const dv = new DataView(local.buffer);
  dv.setUint32(0, 0x04034b50, true); dv.setUint16(8, 8, true); dv.setUint32(18, comp.length, true); dv.setUint32(22, evil.length, true);
  dv.setUint16(26, name.length, true); local.set(name, 30); local.set(comp, 30 + name.length);
  const central = new Uint8Array(46 + name.length);
  const cv = new DataView(central.buffer);
  cv.setUint32(0, 0x02014b50, true); cv.setUint16(10, 8, true); cv.setUint32(20, comp.length, true); cv.setUint32(24, evil.length, true);
  cv.setUint16(28, name.length, true); cv.setUint32(42, 0, true); central.set(name, 46);
  const eocd = new Uint8Array(22);
  const ev = new DataView(eocd.buffer);
  ev.setUint32(0, 0x06054b50, true); ev.setUint16(8, 1, true); ev.setUint16(10, 1, true);
  ev.setUint32(12, central.length, true); ev.setUint32(16, local.length, true);
  const zip = new Uint8Array(local.length + central.length + eocd.length);
  zip.set(local, 0); zip.set(central, local.length); zip.set(eocd, local.length + central.length);
  assert.equal(readZipDirectory(zip)[0].name, 'ckpt/data.pkl');
  const r = await inspectPickleFile(zip, 'model.pt');
  assert.equal(r.kind, 'PyTorch model checkpoint (ZIP)');
  assert.ok(r.details.imports.some(i => i.full === 'posix.system' && i.risk === 'dangerous'));
  assert.equal(r.details.container_verified, true);
});

test('gzip is only opened when the name says pickle', async () => {
  const gz = load('gzip_evil_joblib.bin');
  assert.equal((await inspectPickleFile(gz, 'logs.gz')).kind, null);
  assert.ok(codes(await inspectPickleFile(gz, 'model.pkl.gz')).includes('PICKLE_DANGEROUS_IMPORT'));
});

test('import classification', () => {
  const cases = [
    ['os', 'system', 'dangerous'], ['nt', 'system', 'dangerous'], ['subprocess', 'Popen', 'dangerous'], ['builtins', 'eval', 'dangerous'],
    ['__builtin__', 'exec', 'dangerous'], ['builtins', 'getattr', 'dangerous'], ['socket', 'socket', 'dangerous'], ['pickle', 'loads', 'dangerous'],
    ['marshal', 'loads', 'dangerous'], ['types', 'CodeType', 'dangerous'], ['torch.hub', 'load', 'dangerous'], ['torch', 'load', 'dangerous'],
    ['numpy', 'load', 'dangerous'], ['builtins', 'object.__subclasses__', 'dangerous'], ['webbrowser', 'open', 'dangerous'],
    ['collections', 'OrderedDict', 'safe'], ['torch._utils', '_rebuild_tensor_v2', 'safe'], ['torch', 'HalfStorage', 'safe'],
    ['numpy.core.multiarray', '_reconstruct', 'safe'], ['_codecs', 'encode', 'safe'], ['copy_reg', '_reconstructor', 'safe'],
    ['sklearn.tree', 'DecisionTreeClassifier', 'library'], ['torch.nn.modules.linear', 'Linear', 'library'],
    ['my_pkg', 'Model', 'unknown'], ['builtins', 'type', 'unknown'], ['ossify', 'x', 'unknown'],
  ];
  for (const [m, n, risk] of cases) assert.equal(classifyImport(m, n).risk, risk, `${m}.${n}`);
});

test('limits: huge declared lengths are malformed and deep nesting is bounded', async () => {
  const huge = new Uint8Array([0x80, 0x04, 0x8e, 0, 0, 0, 0, 0, 0, 0, 0x40, 0x2e]);
  assert.ok(codes(await inspectPickleFile(huge, 'x.pkl')).includes('PICKLE_MALFORMED'));
  const deep = new Uint8Array(PICKLE_LIMITS.maxMarkDepth + 10).fill(0x28);
  deep[0] = 0x80; deep[1] = 0x02;
  assert.ok(codes(await inspectPickleFile(deep, 'deep.pkl')).includes('PICKLE_NOT_INSPECTED'));
});

test('empty input is not a pickle', async () => {
  assert.deepEqual(await inspectPickleFile(new Uint8Array(0), 'x.pkl'), { kind: null, findings: [], details: null });
});
