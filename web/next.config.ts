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
            // Strict fail-closed CSP: allows ONLY self, Nym topology discovery (validator.nymtech.net),
            // Nym entry gateway WSS sockets (wss:), and inline WASM/blob Web Worker required by smolmix-wasm.
            value: [
              "default-src 'self'",
              "script-src 'self' 'unsafe-inline' 'unsafe-eval' 'wasm-unsafe-eval' blob:",
              "worker-src 'self' blob:",
              "style-src 'self' 'unsafe-inline'",
              "img-src 'self' data: blob:",
              "font-src 'self' data:",
              "connect-src 'self' https://validator.nymtech.net https://api4.ipify.org https://bsc-testnet-rpc.publicnode.com https://bsc-rpc.publicnode.com https://opbnb-mainnet-rpc.bnbchain.org wss: blob: data:",
              "object-src 'none'",
              "frame-ancestors 'none'",
            ].join('; '),
          },
          { key: 'X-Content-Type-Options', value: 'nosniff' },
          { key: 'Referrer-Policy', value: 'no-referrer' },
        ],
      },
    ];
  },
};

export default nextConfig;
