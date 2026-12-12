import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const read = path => readFile(new URL(path, import.meta.url), 'utf8').then(text => text.replace(/\r\n/g, '\n'));
const [page, backend] = await Promise.all([read('../src/app/firstlight/page.tsx'), read('../../satark_backend.py')]);
const handler = page.slice(page.indexOf('async function runSharedInvestigation'), page.indexOf('function log('));

test('"Run correlation investigation" sends the saved case the session route investigates', () => {
  // The route reads stored evidence by tenant and case; it takes no evidence from the browser.
  const route = backend.slice(backend.indexOf('@router.post("/firstlight/investigate")'));
  assert.match(route, /tenant_id, case_id = body\.get\("tenant_id"\), body\.get\("case_id"\)/);
  assert.match(handler, /'\/api\/firstlight\/investigate'/);
  assert.match(handler, /JSON\.stringify\(\{ tenant_id: tenantId, case_id: persistentCaseId \}\)/);
  assert.doesNotMatch(handler, /evidence:\s*evidence\.map/, 'browser-held evidence must not be posted to the shared engine');
});

test('unsaved evidence gets an explanation instead of a request that cannot succeed', () => {
  assert.match(handler, /if \(!persistentCaseId \|\| !tenantId\)/);
  assert.match(handler, /Save this case to your workspace first/);
});

test('server error details are shown, not only a generic failure', () => {
  assert.match(handler, /payload\?\.detail/);
});
