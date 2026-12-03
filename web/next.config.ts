import type { NextConfig } from 'next';
import { buildSecurityHeaders } from './src/lib/security-headers.mjs';

const securityHeaders = buildSecurityHeaders(process.env);
const isolatedDistDir = process.env.SATARK_NEXT_DIST_DIR;
if (isolatedDistDir && !/^\.next-[a-z0-9_-]{1,48}$/i.test(isolatedDistDir)) {
  throw new Error('SATARK_NEXT_DIST_DIR must be a local .next-* directory name.');
}

const nextConfig: NextConfig = {
  output: 'standalone',
  poweredByHeader: false,
  ...(isolatedDistDir ? { distDir: isolatedDistDir } : {}),
  async headers() {
    return [
      {
        source: '/:path*',
        headers: securityHeaders,
      },
      {
        // API errors, including framework-generated 405 responses, must not
        // inherit cacheable defaults even when a handler returns no body data.
        source: '/api/:path*',
        headers: [{ key: 'Cache-Control', value: 'no-store' }],
      },
    ];
  },
};

export default nextConfig;
