const baseHeaders = [
  { key: 'X-Content-Type-Options', value: 'nosniff' },
  { key: 'X-Frame-Options', value: 'DENY' },
  { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
  { key: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=()' },
  { key: 'Cross-Origin-Opener-Policy', value: 'same-origin' },
  { key: 'X-DNS-Prefetch-Control', value: 'off' },
  { key: 'Strict-Transport-Security', value: 'max-age=31536000; includeSubDomains' },
];

export function buildSecurityHeaders(env = process.env) {
  const connectSources = "'self'";
  // Next's development React Refresh runtime evaluates a generated function
  // under webpack. Keep that dev-only requirement out of production CSP.
  const development = env.NODE_ENV === 'development';
  // Tesseract.js compiles its bundled WebAssembly core. CSP's narrow
  // wasm-unsafe-eval source enables WebAssembly compilation without granting
  // the broader JavaScript eval()/Function() capability of unsafe-eval.
  const scriptSources = development
    ? "'self' 'unsafe-inline' 'unsafe-eval' 'wasm-unsafe-eval'"
    : "'self' 'unsafe-inline' 'wasm-unsafe-eval'";
  const devConnectSources = development ? ' ws:' : '';
  const csp = [
    "default-src 'self'",
    "base-uri 'none'",
    "object-src 'none'",
    "frame-ancestors 'none'",
    "form-action 'self'",
    `script-src ${scriptSources}`,
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data: blob:",
    "font-src 'self' data:",
    `connect-src ${connectSources}${devConnectSources}`,
    "media-src 'self' data: blob:",
    "worker-src 'self' blob:",
  ].join('; ');

  return [
    ...baseHeaders,
    { key: 'Content-Security-Policy', value: csp },
  ];
}
