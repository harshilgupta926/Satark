import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { RESPONSE_ACTIONS, buildPayload, confirmationFor, describeTarget } from '../src/lib/response-actions.mjs';

const SENSOR = '44444444-4444-4444-8444-444444444444';

test('every server action has a form definition', () => {
  const policy = readFileSync(new URL('../../firstlight_endpoint_policy.py', import.meta.url), 'utf8');
  for (const action of ['native.kill_process', 'native.quarantine_file', 'native.stop_service']) {
    assert.ok(policy.includes(`"${action}"`), `${action} missing from the Python policy`);
    assert.ok(RESPONSE_ACTIONS[action], `${action} missing from the web form`);
  }
  assert.ok(RESPONSE_ACTIONS['native.block_ip']);
});

test('payloads carry exactly the fields the server validates', () => {
  const kill = buildPayload('native.kill_process', SENSOR, { pid: '4242', start_ticks: '987654', process_name: 'xmrig' });
  assert.deepEqual(kill.payload, { sensor_id: SENSOR, pid: 4242, start_ticks: 987654, process_name: 'xmrig' });
  const quarantine = buildPayload('native.quarantine_file', SENSOR, { path: '/home/a/x.sh', sha256: 'A'.repeat(64) });
  assert.equal(quarantine.payload.sha256, 'a'.repeat(64));
  assert.match(buildPayload('native.kill_process', SENSOR, { pid: '12a', start_ticks: '1', process_name: 'x' }).error, /whole number/);
  assert.match(buildPayload('native.stop_service', SENSOR, {}).error, /service unit/);
  assert.match(buildPayload('native.reboot', SENSOR, {}).error, /not supported/);
});

test('confirmation phrases match the Python policy format', () => {
  assert.equal(confirmationFor('native.block_ip', SENSOR, { ip_address: '8.8.8.8' }), `CONFIRM BLOCK_IP ${SENSOR} 8.8.8.8`);
  assert.equal(confirmationFor('native.kill_process', SENSOR, { pid: 4242, start_ticks: 987654 }), `CONFIRM KILL_PROCESS ${SENSOR} 4242:987654`);
  assert.equal(confirmationFor('native.quarantine_file', SENSOR, { sha256: 'ab'.repeat(32) }), `CONFIRM QUARANTINE_FILE ${SENSOR} ${'ab'.repeat(8)}`);
  assert.equal(confirmationFor('native.stop_service', SENSOR, { unit: 'miner.service' }), `CONFIRM STOP_SERVICE ${SENSOR} miner.service`);
  const policy = readFileSync(new URL('../../firstlight_endpoint_policy.py', import.meta.url), 'utf8');
  assert.ok(policy.includes('f"CONFIRM KILL_PROCESS {sensor_id} {payload[\'pid\']}:{payload[\'start_ticks\']}"'));
  assert.ok(policy.includes('f"CONFIRM QUARANTINE_FILE {sensor_id} {payload[\'sha256\'][:16]}"'));
  assert.ok(policy.includes('f"CONFIRM STOP_SERVICE {sensor_id} {payload[\'unit\']}"'));
});

test('targets are described in plain words', () => {
  assert.equal(describeTarget('native.kill_process', { pid: 9, process_name: 'xmrig' }), 'xmrig (PID 9)');
  assert.equal(describeTarget('native.stop_service', { unit: 'miner.service' }), 'miner.service');
});
