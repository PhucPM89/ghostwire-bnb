import type { Metadata } from 'next';
import { Geist, Geist_Mono } from 'next/font/google';
import './globals.css';

const geistSans = Geist({
  variable: '--font-geist-sans',
  subsets: ['latin'],
});

const geistMono = Geist_Mono({
  variable: '--font-geist-mono',
  subsets: ['latin'],
});

export const metadata: Metadata = {
  title: 'GhostWire v6.0 — Dual-Exit Nym Mixnet Privacy for BNB Wallets, Apps & Agents',
  description:
    'Hide the route. Prove the state. Uncloak zero agents. On-chain enforced Dual-Exit Disjoint Nym Mixnet, 13-vector fail-closed egress firewall, k-Anonymous EIP-1186 MPT proofs, 0.00-byte wire-size variance, and E2E X25519 ERC-8004 agent encryption.',
  icons: { icon: '/icon.svg', shortcut: '/icon.svg' },
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className={`${geistSans.variable} ${geistMono.variable}`}>
      <body className="antialiased bg-[#080708] text-white selection:bg-emerald-400/30 selection:text-emerald-100">
        {children}
      </body>
    </html>
  );
}
