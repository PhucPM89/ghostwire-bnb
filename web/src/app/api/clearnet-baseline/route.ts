import { NextResponse } from 'next/server';

export const dynamic = 'force-dynamic';

const AUDITOR_ADDRESS = '0xC98302d93a5F851bC31aFC75877432774B9938fF';

async function measureRpc(url: string, body: object): Promise<{ ms: number; result: string }> {
  const t0 = performance.now();
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(12_000),
  });
  const json = (await res.json()) as { result?: string };
  return { ms: Math.round(performance.now() - t0), result: json.result ?? '0x0' };
}

/**
 * Same-origin Clearnet Baseline Comparator.
 * Allows the browser tab to enforce STRICT ZERO-RPC CSP (zero clearnet RPC hosts in `connect-src`)
 * and keep the 7-Vector Fail-Closed Firewall ARMED 100% of the time, while still reporting exact
 * live clearnet source IP + clearnet RPC latencies alongside the browser's 5-hop Nym Mixnet run.
 */
let cachedLatencies: {
  ts: number;
  latenciesMs: { bscTestnetBlock: number; bscTestnetBalance: number; bscMainnetBlock: number; opBnbBlock: number };
} | null = null;
const LATENCY_CACHE_TTL_MS = 15_000;

export async function GET(request: Request) {
  const { searchParams } = new URL(request.url);
  if (searchParams.get('optIn') !== '1') {
    return NextResponse.json(
      {
        ok: false,
        error:
          'PRIVACY_GUARD: Clearnet latency comparator requires explicit opt-in (?optIn=1) so zero clearnet probes fire automatically.',
      },
      { status: 400, headers: { 'Cache-Control': 'no-store' } }
    );
  }
  try {
    // Round-6 MED-2 FIX: Use Vercel trusted header (`x-vercel-forwarded-for` / `x-real-ip`) without
    // letting spoofed `X-Forwarded-For: 127.0.0.1` force outbound ipify calls that leak hosting server IP!
    const rawHdr =
      request.headers.get('x-vercel-forwarded-for') ||
      request.headers.get('x-real-ip') ||
      request.headers.get('x-forwarded-for') ||
      '';
    const rawIp = (rawHdr.split(',')[0]?.trim() || '').replace(/^::ffff:/i, '');
    const parts = rawIp.split('.');
    const isPrivateOrLocal =
      !rawIp ||
      rawIp === '::1' ||
      rawIp === '127.0.0.1' ||
      rawIp.startsWith('10.') ||
      rawIp.startsWith('192.168.');
    const clearnetIp =
      !isPrivateOrLocal && parts.length === 4 ? `${parts[0]}.${parts[1]}.x.x (redacted)` : 'local/redacted';

    let latenciesMs = cachedLatencies && Date.now() - cachedLatencies.ts < LATENCY_CACHE_TTL_MS ? cachedLatencies.latenciesMs : null;
    if (!latenciesMs) {
      const [c1, c2, c3, c4] = await Promise.all([
        measureRpc('https://bsc-testnet-rpc.publicnode.com', { jsonrpc: '2.0', id: 1, method: 'eth_blockNumber', params: [] }),
        measureRpc('https://bsc-testnet-rpc.publicnode.com', { jsonrpc: '2.0', id: 2, method: 'eth_getBalance', params: [AUDITOR_ADDRESS, 'latest'] }),
        measureRpc('https://bsc-rpc.publicnode.com', { jsonrpc: '2.0', id: 3, method: 'eth_blockNumber', params: [] }),
        measureRpc('https://opbnb-mainnet-rpc.bnbchain.org', { jsonrpc: '2.0', id: 4, method: 'eth_blockNumber', params: [] }),
      ]);
      latenciesMs = {
        bscTestnetBlock: c1.ms,
        bscTestnetBalance: c2.ms,
        bscMainnetBlock: c3.ms,
        opBnbBlock: c4.ms,
      };
      cachedLatencies = { ts: Date.now(), latenciesMs };
    }

    return NextResponse.json(
      { ok: true, clearnetIp, latenciesMs },
      { headers: { 'Cache-Control': 'no-store' } }
    );
  } catch (err) {
    return NextResponse.json(
      { ok: false, error: (err as Error).message },
      { status: 502, headers: { 'Cache-Control': 'no-store' } }
    );
  }
}
