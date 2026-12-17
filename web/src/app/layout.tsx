import type { Metadata } from 'next';
import './globals.css';

export const metadata: Metadata = {
  title: 'GhostWire v2.1 — Nym 5-Hop Mixnet Firewall & k-Anonymous BNB Chain SDK',
  description:
    'Zero-Trust Cryptographically Attested, k-Anonymous Split-Circuit Nym Mixnet Engine & 9-Vector Fail-Closed Egress Firewall for BNB Chain wallets, dApps & AI agents.',
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen bg-[#07090f] text-[#e6ecf8] selection:bg-emerald-500/30">
        {children}
      </body>
    </html>
  );
}
