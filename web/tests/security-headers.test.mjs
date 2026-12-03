import test from 'node:test';
import assert from 'node:assert/strict';
import { buildSecurityHeaders } from '../src/lib/security-headers.mjs';

function cspFor(env) {
  return buildSecurityHeaders(env).find(header => header.key === 'Content-Security-Policy')?.value ?? '';
}

test('production CSP permits WebAssembly compilation without JavaScript eval', () => {
  const csp = cspFor({ NODE_ENV: 'production' });
  assert.match(csp, /script-src[^;]*'wasm-unsafe-eval'/);
  assert.doesNotMatch(csp, /script-src[^;]*'unsafe-eval'/);
});

test('development CSP retains the Next.js runtime requirement', () => {
  const csp = cspFor({ NODE_ENV: 'development' });
  assert.match(csp, /script-src[^;]*'unsafe-eval'/);
  assert.match(csp, /script-src[^;]*'wasm-unsafe-eval'/);
});

test('Next.js production config suppresses the framework fingerprint header', async () => {
  const { readFile } = await import('node:fs/promises');
  const config = await readFile(new URL('../next.config.ts', import.meta.url), 'utf8');
  assert.match(config, /poweredByHeader:\s*false/);
});
