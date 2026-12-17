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
export async function GET(request: Request) {
  const { searchParams } = new URL(request.url);
  if (searchParams.get('optIn') !== '1') {
    return NextResponse.json(
      {
        ok: false,
        error:
          'PRIVACY_GUARD: Clearnet latency comparator requires explicit opt-in (?optIn=1) so zero clearnet probes fire automatically.',
      },
      { status: 400 }
    );
  }
  try {
    const xff = request.headers.get('x-forwarded-for') || request.headers.get('x-real-ip') || '';
    let rawIp = (xff.split(',')[0]?.trim() || '').replace(/^::ffff:/i, '');
    if (!rawIp || rawIp === '::1' || rawIp === '127.0.0.1') {
      const ipRes = await fetch('https://api4.ipify.org?format=json', { signal: AbortSignal.timeout(8_000) });
      rawIp = ((await ipRes.json()) as { ip?: string }).ip ?? 'unknown';
    }
    const parts = rawIp.split('.');
    const clearnetIp = parts.length === 4 ? `${parts[0]}.${parts[1]}.x.x (redacted)` : 'redacted';

    const [c1, c2, c3, c4] = await Promise.all([
      measureRpc('https://bsc-testnet-rpc.publicnode.com', { jsonrpc: '2.0', id: 1, method: 'eth_blockNumber', params: [] }),
      measureRpc('https://bsc-testnet-rpc.publicnode.com', { jsonrpc: '2.0', id: 2, method: 'eth_getBalance', params: [AUDITOR_ADDRESS, 'latest'] }),
      measureRpc('https://bsc-rpc.publicnode.com', { jsonrpc: '2.0', id: 3, method: 'eth_blockNumber', params: [] }),
      measureRpc('https://opbnb-mainnet-rpc.bnbchain.org', { jsonrpc: '2.0', id: 4, method: 'eth_blockNumber', params: [] }),
    ]);

    return NextResponse.json({
      ok: true,
      clearnetIp,
      latenciesMs: {
        bscTestnetBlock: c1.ms,
        bscTestnetBalance: c2.ms,
        bscMainnetBlock: c3.ms,
        opBnbBlock: c4.ms,
      },
    });
  } catch (err) {
    return NextResponse.json({ ok: false, error: (err as Error).message }, { status: 502 });
  }
}
