import { isAcceptableRedisRestUrl } from './redis-rest-url.mjs';
/**
 * Configuration-aware capability registry.
 * Configured dependencies are not healthy until a real runtime probe proves it.
 * Never include secret values in this response.
 */
const hasValue = value => typeof value === 'string' && value.trim().length > 0;
function isSelfHostedApiUrl(value, allowLocalHttp = true) {
  if (!hasValue(value)) return false;
  try {
    const url = new URL(value.trim());
    const localHosts = new Set(['localhost', '127.0.0.1', '::1', 'firstlight-api']);
    const allowed = url.protocol === 'https:' || (allowLocalHttp && url.protocol === 'http:' && localHosts.has(url.hostname));
    return allowed && !url.username && !url.password && !url.search && !url.hash;
  } catch { return false; }
}

/**
 * `fallback` describes what a user gets when the dependency is not configured:
 * 'local' = a working in-browser/per-instance substitute is active; 'optional' = a feature that
 * simply needs a connected backend. Neither is an error, so the UI does not render them as failures.
 */
function capability(id, name, configured, details, configuredStatus = 'configured', fallback = undefined) {
  const item = { id, name, status: configured ? configuredStatus : 'disabled', configured: Boolean(configured), healthVerified: false, details };
  if (!configured && fallback) item.fallback = fallback;
  return item;
}

/** @param {Record<string, string | undefined>} [env={}] */
export function buildCapabilityRegistry(env = {}) {
  const storageConfigured = isSelfHostedApiUrl(env.SATARK_API_INTERNAL_URL, env.VERCEL !== '1');
  const firstlightConfigured = storageConfigured;
  // In Compose the web tier receives only presence flags for these API-side
  // settings, never the sensor keys themselves; a single-process setup may set
  // the real variables instead.
  const sensorKeysPresent = hasValue(env.FIRSTLIGHT_SENSOR_KEYS_CONFIGURED) ||
    hasValue(env.FIRSTLIGHT_SENSOR_ENCRYPTION_KEYS) || hasValue(env.FIRSTLIGHT_SENSOR_ENCRYPTION_KEY);
  const protectedNetworksPresent = hasValue(env.FIRSTLIGHT_PROTECTED_NETWORKS_CONFIGURED) ||
    hasValue(env.FIRSTLIGHT_NATIVE_PROTECTED_NETWORKS);
  const nativeSensorConfigured = firstlightConfigured && sensorKeysPresent;
  const nativeResponseConfigured = env.SATARK_ENABLE_LIVE_RESPONSE === 'true' &&
    nativeSensorConfigured && protectedNetworksPresent;
  const redisConfigured = isAcceptableRedisRestUrl(env.UPSTASH_REDIS_REST_URL) && hasValue(env.UPSTASH_REDIS_REST_TOKEN);
  const modelConfigured = hasValue(env.SATARK_OLLAMA_BASE_URL) && hasValue(env.SATARK_OLLAMA_MODEL);
  const capabilities = [
    capability('analysis.deterministic', 'Built-in checks', true, 'Message, link and file checks run with SATARK’s own rules.'),
    capability('storage.self_hosted', 'Team workspace', storageConfigured,
      storageConfigured
        ? 'Cases, evidence and reports are saved on your SATARK server and shared with your team.'
        : 'Browser-only mode: cases, evidence and reports stay in this browser and are never uploaded. Connect a SATARK server to share them with your team.',
      'configured', 'local'),
    capability('rate_limit.shared', 'Abuse protection', redisConfigured,
      redisConfigured ? 'Request limits are shared across all of this site’s servers.'
        : env.VERCEL === '1' ? 'Request limits apply per server instance (best effort); checks stay available.'
          : 'Request limits apply to this server only.',
      'configured', 'local'),
    capability('ai.local_model', 'Private AI assistant', modelConfigured,
      modelConfigured ? 'Uses your own AI model server. Nothing is sent to a third-party AI service.'
        : 'Off. Checks use SATARK’s built-in rules; no AI service is used.'),
    capability('firstlight.investigation', 'Incident investigation', firstlightConfigured,
      firstlightConfigured ? 'Investigations run on your SATARK server and are saved with the case.'
        : 'Investigations run in this browser with the same rules as the server version.',
      'configured', 'local'),
    capability('telemetry.native', 'Linux endpoint monitoring', nativeSensorConfigured,
      nativeSensorConfigured ? 'Ready to enroll Linux machines in a case.'
        : 'Available with a SATARK server: enroll Linux machines to collect sign-in and file-change events.', 'configured', 'optional'),
    capability('detection.rules', 'Detection rules', true,
      'Built-in rules, each checked against examples that should and should not trigger it.', 'unverified'),
    capability('response.live', 'Response actions', nativeResponseConfigured,
      nativeResponseConfigured ? 'On. Every action needs approval and is recorded.'
        : 'Off. Response actions stay off until an administrator turns them on.'),
    capability('notifications.delivery', 'Alert notifications', false,
      'Not available yet.'),
  ];
  return {
    schemaVersion: 1,
    status: capabilities.some(item => item.status === 'degraded') ? 'degraded' : 'configuration-only',
    generatedAt: new Date().toISOString(),
    healthProbesRun: false,
    productionReady: false,
    capabilities,
    note: 'Configuration is not health. This endpoint performs no network probes, tenant-isolation tests, provider actions or production-readiness checks. "disabled" means not configured or intentionally disabled; "unverified" means implementation exists but end-to-end operation has not been proven.',
  };
}
