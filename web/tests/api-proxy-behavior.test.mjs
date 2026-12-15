// Behavioral tests for the same-origin SATARK API proxy (src/lib/satark-api-proxy.ts).
// Node strips the TypeScript types natively, so the real module is exercised
// against a throwaway local upstream instead of being matched by regex.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';

const { proxySatarkApi } = await import('../src/lib/satark-api-proxy.ts');

const seen = [];
let nextReply = { status: 200, body: '{"ok":true}', headers: { 'content-type': 'application/json' } };
const upstream = createServer((req, res) => {
  const chunks = [];
  req.on('data', chunk => chunks.push(chunk));
  req.on('end', () => {
    seen.push({ method: req.method, url: req.url, headers: req.headers, body: Buffer.concat(chunks) });
    const reply = nextReply;
    if (reply.chunks) {
      res.writeHead(reply.status, reply.headers);
      for (const part of reply.chunks) res.write(part);
      res.end();
      return;
    }
    res.writeHead(reply.status, reply.headers);
    res.end(reply.body);
  });
});
await new Promise(resolve => upstream.listen(0, '127.0.0.1', resolve));
const port = upstream.address().port;
process.env.SATARK_API_INTERNAL_URL = `http://127.0.0.1:${port}`;
delete process.env.SATARK_PUBLIC_ORIGIN;
test.after(() => upstream.close());

const ORIGIN = 'https://satark.example';

function streamOf(totalBytes, chunkBytes = 64 * 1024) {
  let sent = 0;
  return new ReadableStream({
    pull(controller) {
      if (sent >= totalBytes) { controller.close(); return; }
      const size = Math.min(chunkBytes, totalBytes - sent);
      sent += size;
      controller.enqueue(new Uint8Array(size).fill(0x61));
    },
  });
}

test('rejects an unsafe request without a same-origin Origin header', async () => {
  const response = await proxySatarkApi(new Request(ORIGIN + '/api/cases', { method: 'POST', body: '{}' }));
  assert.equal(response.status, 403);
  assert.equal(response.headers.get('cache-control'), 'no-store');
});

test('rejects a cross-site Origin on state-changing requests', async () => {
  const response = await proxySatarkApi(new Request(ORIGIN + '/api/auth/login', {
    method: 'POST', body: '{}', headers: { origin: 'https://evil.example' },
  }));
  assert.equal(response.status, 403);
});

test('forwards a same-origin request with the rewritten origin and forwarded scheme', async () => {
  seen.length = 0;
  nextReply = { status: 201, body: '{"case":{}}', headers: { 'content-type': 'application/json', 'set-cookie': 'a=b; HttpOnly' } };
  const response = await proxySatarkApi(new Request(ORIGIN + '/api/cases?tenant_id=x', {
    method: 'POST', body: '{"title":"t"}',
    headers: { origin: ORIGIN, 'content-type': 'application/json', cookie: 'satark_session=s', 'x-evil': '1' },
  }));
  assert.equal(response.status, 201);
  assert.equal(response.headers.get('cache-control'), 'no-store');
  assert.equal(response.headers.get('set-cookie'), 'a=b; HttpOnly');
  const forwarded = seen.at(-1);
  assert.equal(forwarded.url, '/api/cases?tenant_id=x');
  assert.equal(forwarded.headers.origin, `https://127.0.0.1:${port}`);
  assert.equal(forwarded.headers['x-forwarded-proto'], 'https');
  assert.equal(forwarded.headers.cookie, 'satark_session=s');
  assert.equal(forwarded.headers['x-evil'], undefined);
  assert.equal(forwarded.body.toString(), '{"title":"t"}');
});

test('stops reading a chunked request body without Content-Length once it exceeds 8 MiB', async () => {
  seen.length = 0;
  const request = new Request(ORIGIN + '/api/evidence', {
    method: 'POST', body: streamOf(9 * 1024 * 1024), duplex: 'half', headers: { origin: ORIGIN },
  });
  assert.equal(request.headers.get('content-length'), null);
  const response = await proxySatarkApi(request);
  assert.equal(response.status, 413);
  assert.equal(seen.length, 0, 'an oversized body must never reach the upstream');
});

test('accepts a chunked request body within the limit', async () => {
  seen.length = 0;
  nextReply = { status: 201, body: '{}', headers: { 'content-type': 'application/json' } };
  const request = new Request(ORIGIN + '/api/evidence', {
    method: 'POST', body: streamOf(200 * 1024), duplex: 'half', headers: { origin: ORIGIN },
  });
  const response = await proxySatarkApi(request);
  assert.equal(response.status, 201);
  assert.equal(seen.at(-1).body.length, 200 * 1024);
});

test('rejects a declared oversized or malformed Content-Length before reading', async () => {
  const big = await proxySatarkApi(new Request(ORIGIN + '/api/cases', {
    method: 'POST', body: '{}', headers: { origin: ORIGIN, 'content-length': String(9 * 1024 * 1024) },
  }));
  assert.equal(big.status, 413);
});

test('bounds a chunked upstream response without Content-Length', async () => {
  const chunk = Buffer.alloc(1024 * 1024, 0x62);
  nextReply = { status: 200, headers: { 'content-type': 'application/octet-stream' }, chunks: Array.from({ length: 17 }, () => chunk) };
  const response = await proxySatarkApi(new Request(ORIGIN + '/api/evidence/x/download?tenant_id=t'));
  assert.equal(response.status, 502);
});

test('relays a body-less 204 upstream reply instead of failing as unavailable', async () => {
  nextReply = { status: 204, body: '', headers: {} };
  const response = await proxySatarkApi(new Request(ORIGIN + '/api/workspaces/invitations?tenant_id=t&invitation_id=i', {
    method: 'DELETE', headers: { origin: ORIGIN },
  }));
  assert.equal(response.status, 204);
  assert.equal(await response.text(), '');
});

test('relays the upstream evidence Content-Security-Policy sandbox header', async () => {
  nextReply = { status: 200, body: 'bytes', headers: { 'content-type': 'application/octet-stream', 'content-security-policy': 'sandbox', 'content-disposition': 'attachment; filename="e.bin"' } };
  const response = await proxySatarkApi(new Request(ORIGIN + '/api/evidence/x/download?tenant_id=t'));
  assert.equal(response.status, 200);
  assert.equal(response.headers.get('content-security-policy'), 'sandbox');
  assert.equal(response.headers.get('content-disposition'), 'attachment; filename="e.bin"');
});

test('rejects request targets that try to escape the /api prefix', async () => {
  const response = await proxySatarkApi(new Request(ORIGIN + '/other'));
  assert.equal(response.status, 400);
});
