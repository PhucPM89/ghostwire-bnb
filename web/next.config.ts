import type { NextConfig } from 'next';

const nextConfig: NextConfig = {
  reactStrictMode: true,
  images: { unoptimized: true },
  async headers() {
    return [
      {
        source: '/(.*)',
        headers: [
          {
            key: 'Content-Security-Policy',
            // STRICT ZERO-RPC FAIL-CLOSED CSP (v1.2):
            // ZERO BNB Chain RPC domains and ZERO external echo hosts are permitted in browser clearnet!
            // Browser can ONLY connect to:
            //   1. 'self' (same-origin Next.js UI & APIs)
            //   2. https://validator.nymtech.net (Nym Documented Bootstrap Exception #1: topology discovery)
            //   3. wss: (Nym Documented Bootstrap Exception #2: Sphinx entry gateway socket, further pinned by runtime firewall)
            //   4. blob:/data: (in-memory smolmix-wasm Web Worker)
            value: [
              "default-src 'self'",
              "script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval' blob:",
              "worker-src 'self' blob:",
              "style-src 'self' 'unsafe-inline'",
              "img-src 'self' data: blob:",
              "font-src 'self' data:",
              "connect-src 'self' https://validator.nymtech.net wss: blob: data:",
              "frame-src 'none'",
              "form-action 'self'",
              "base-uri 'self'",
              "object-src 'none'",
              "frame-ancestors 'none'",
            ].join('; '),
          },
          { key: 'X-Frame-Options', value: 'DENY' },
          { key: 'X-Content-Type-Options', value: 'nosniff' },
          { key: 'Referrer-Policy', value: 'no-referrer' },
          { key: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=()' },
          { key: 'Strict-Transport-Security', value: 'max-age=63072000; includeSubDomains; preload' },
          { key: 'X-DNS-Prefetch-Control', value: 'off' },
        ],
      },
    ];
  },
};

export default nextConfig;
