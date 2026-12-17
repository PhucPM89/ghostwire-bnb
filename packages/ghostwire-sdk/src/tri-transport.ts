import { mixDNS } from '@nymproject/mix-dns';
import { MixWebSocket } from '@nymproject/mix-websocket';

export interface MixDnsResolution {
  hostname: string;
  resolvedIp: string;
  latencyMs: number;
}

export interface MixWsBlockHead {
  blockNumber: number;
  blockHash: string;
  timestampHex: string;
  receivedAtMs: number;
}

export interface MixWsStreamResult {
  endpoint: string;
  connectMs: number;
  subscriptionId: string;
  heads: MixWsBlockHead[];
}

/**
 * Resolves BNB Chain RPC hostnames inside the 5-hop Nym Sphinx Mixnet via `@nymproject/mix-dns`
 * — completely eliminating ISP / local router DNS query leakage!
 */
export async function resolveBnbRpcsViaMixDns(hostnames: string[]): Promise<MixDnsResolution[]> {
  const results: MixDnsResolution[] = [];
  for (const hostname of hostnames) {
    const t0 = performance.now();
    const resolvedIp = await mixDNS(hostname);
    results.push({
      hostname,
      resolvedIp,
      latencyMs: Math.round(performance.now() - t0),
    });
  }
  return results;
}

/**
 * Opens an encrypted WebSocket strictly inside the 5-hop Nym Sphinx Mixnet (`@nymproject/mix-websocket`),
 * subscribes to live BNB Smart Chain `eth_subscribe("newHeads")`, captures `targetHeads` live blocks,
 * and closes the socket cleanly.
 */
export function subscribeBnbNewHeadsOverMixnet(
  wssUrl = 'wss://bsc-testnet-rpc.publicnode.com',
  targetHeads = 3,
  timeoutMs = 35_000
): Promise<MixWsStreamResult> {
  const parsed = new URL(wssUrl);
  if (parsed.protocol !== 'wss:') {
    return Promise.reject(new Error(`[GhostWire Fail-Closed] Refusing non-TLS MixWebSocket URL: ${wssUrl}`));
  }
  return new Promise((resolve, reject) => {
    const started = performance.now();
    let connectMs = 0;
    let subscriptionId = '';
    const heads: MixWsBlockHead[] = [];
    let settled = false;

    const finish = (err?: unknown) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        void Promise.resolve(ws.close()).catch(() => {});
      } catch {
        // ignore close race
      }
      if (err) reject(err);
      else resolve({ endpoint: wssUrl, connectMs, subscriptionId, heads });
    };

    const timer = setTimeout(() => {
      if (heads.length > 0) finish();
      else finish(new Error(`MixWebSocket newHeads timed out after ${timeoutMs}ms`));
    }, timeoutMs);

    const ws = new MixWebSocket(wssUrl);

    ws.addEventListener('open', () => {
      connectMs = Math.round(performance.now() - started);
      try {
        void Promise.resolve(
          ws.send(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_subscribe', params: ['newHeads'] }))
        ).catch(finish);
      } catch (sendErr) {
        finish(sendErr);
      }
    });

    ws.addEventListener('message', (rawEv: Event) => {
      const ev = rawEv as MessageEvent;
      try {
        const text =
          typeof ev.data === 'string'
            ? ev.data
            : ev.data instanceof Uint8Array
              ? new TextDecoder().decode(ev.data)
              : ev.data instanceof ArrayBuffer
                ? new TextDecoder().decode(new Uint8Array(ev.data))
                : String(ev.data);
        const msg = JSON.parse(text) as {
          id?: number;
          result?: string;
          method?: string;
          params?: { subscription?: string; result?: { number?: string; hash?: string; timestamp?: string } };
        };
        if (msg.id === 1 && typeof msg.result === 'string') {
          subscriptionId = msg.result;
          return;
        }
        if (msg.method === 'eth_subscription' && msg.params?.result?.number) {
          heads.push({
            blockNumber: parseInt(msg.params.result.number, 16),
            blockHash: msg.params.result.hash ?? '',
            timestampHex: msg.params.result.timestamp ?? '0x0',
            receivedAtMs: Math.round(performance.now() - started),
          });
          if (heads.length >= targetHeads) {
            finish();
          }
        }
      } catch {
        // ignore non-JSON frame
      }
    });

    ws.addEventListener('error', (err: Event) => {
      finish(err instanceof Error ? err : new Error('MixWebSocket error'));
    });

    ws.addEventListener('close', () => {
      if (heads.length > 0) finish();
      else finish(new Error('MixWebSocket closed by remote RPC before receiving block heads'));
    });
  });
}
