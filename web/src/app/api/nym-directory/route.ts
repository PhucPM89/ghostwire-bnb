import { NextResponse } from 'next/server';

export const dynamic = 'force-dynamic';

interface NymNodeEntry {
  nodeId: number;
  hostname: string;
  location: string;
  ed25519Key: string;
  exitIprAddress: string;
  buildVersion: string;
  isEntry: boolean;
  isExitIpr: boolean;
}

interface CachedDirectory {
  fetchedAt: number;
  totalNodes: number;
  gatewayHosts: string[];
  ipIndex: Record<string, NymNodeEntry>;
}

let cache: CachedDirectory | null = null;
const TTL_MS = 5 * 60 * 1000;

interface RawNymNode {
  node_id: number;
  description?: {
    declared_role?: {
      entry?: boolean;
      exit_ipr?: boolean;
      exit_nr?: boolean;
      mixnode?: boolean;
    };
    host_information?: {
      ip_address?: string[];
      hostname?: string;
      keys?: { ed25519?: string };
    };
    auxiliary_details?: { location?: string };
    build_information?: { build_version?: string };
    ip_packet_router?: { address?: string };
  };
}

const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const IPV6_RE = /^(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}$/i;
const VALID_FQDN_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$/;
const BLOCKED_HOST_SUBSTRINGS = [
  'bnbchain', 'publicnode', 'drpc', 'omniatech', 'ankr', 'nodereal', 'binance',
  'llamarpc', '1rpc', 'infura', 'alchemy', 'quicknode', 'localhost', 'internal', 'local',
];

function isPublicIpLiteral(ip: string): boolean {
  const m4 = ip.match(IPV4_RE);
  if (m4) {
    const [a, b, c, d] = [Number(m4[1]), Number(m4[2]), Number(m4[3]), Number(m4[4])];
    if (a > 255 || b > 255 || c > 255 || d > 255) return false;
    if (a === 0 || a === 10 || a === 127) return false; // 0.0.0.0/8, 10/8, loopback
    if (a === 100 && b >= 64 && b <= 127) return false; // CGNAT
    if (a === 169 && b === 254) return false; // link-local
    if (a === 172 && b >= 16 && b <= 31) return false; // RFC1918
    if (a === 192 && b === 168) return false; // RFC1918
    if (a >= 224) return false; // multicast / reserved
    return true;
  }
  if (IPV6_RE.test(ip) && ip.includes(':')) {
    const low = ip.toLowerCase();
    // Round-6 MED-1 FIX: Block IPv4-mapped IPv6 (`::ffff:...`), link-local `fe80::/10` (`fe80..febf`), ULA `fc/fd`, loopback `::1`, unspecified `::`
    if (
      low === '::' ||
      low === '::1' ||
      low.startsWith('::ffff:') ||
      low.startsWith('0:0:0:0:0:ffff:') ||
      low.startsWith('fc') ||
      low.startsWith('fd') ||
      /^fe[89ab][0-9a-f]:/i.test(low)
    ) {
      return false;
    }
    return true;
  }
  return false;
}

export async function GET(request: Request) {
  const { searchParams } = new URL(request.url);
  // Red-Team v2.0 Fix [CRITICAL-2]: Reject `?ip=<exitIp>` clearnet lookups so the browser NEVER
  // sends its Nym Exit IP to this backend over clearnet (eliminates Real-IP <-> Exit-IP log correlation!).
  // Clients receive the full directory snapshot and match their Nym Exit IP 100% locally in RAM.
  if (searchParams.has('ip')) {
    return NextResponse.json(
      {
        ok: false,
        error:
          'PRIVACY_GUARD: Per-IP clearnet directory queries (?ip=...) are disabled to prevent backend Real-IP <-> Exit-IP correlation. Match exit IPs locally in browser RAM using the returned ipIndex.',
      },
      { status: 400 }
    );
  }

  try {
    if (!cache || Date.now() - cache.fetchedAt > TTL_MS) {
      const res = await fetch('https://validator.nymtech.net/api/v1/nym-nodes/described', {
        signal: AbortSignal.timeout(20_000),
        headers: { 'user-agent': 'GhostWire-DirectorySync/2.0' },
      });
      if (!res.ok) {
        throw new Error(`Nym validator directory HTTP ${res.status}`);
      }
      const json = (await res.json()) as { data?: RawNymNode[] };
      const nodes = json.data ?? [];
      const entryIpSet = new Set<string>();
      const ipIndexMap = new Map<string, NymNodeEntry>();

      for (const n of nodes) {
        const isEntry = Boolean(n.description?.declared_role?.entry);
        const isExitIpr = Boolean(n.description?.declared_role?.exit_ipr);
        const hostname = n.description?.host_information?.hostname?.trim().toLowerCase() ?? '';
        const ips = n.description?.host_information?.ip_address ?? [];

        // Red-Team v2.1 Fix [HIGH-1]: Strict public IP & non-RPC FQDN filtering for bonded declared_role.entry === true
        if (
          isEntry &&
          hostname &&
          VALID_FQDN_RE.test(hostname) &&
          !BLOCKED_HOST_SUBSTRINGS.some((bad) => hostname.includes(bad))
        ) {
          entryIpSet.add(hostname);
        }

        for (const rawIp of ips) {
          const ip = rawIp.trim().toLowerCase().replace(/^\[|\]$/g, '');
          if (!isPublicIpLiteral(ip)) continue;
          if (isEntry) {
            entryIpSet.add(ip);
          }
          // Round-2 MED-1 FIX: Never let a non-exit node overwrite a verified Exit IPR entry!
          const existing = ipIndexMap.get(ip);
          if (!existing || (!existing.isExitIpr && isExitIpr)) {
            ipIndexMap.set(ip, {
              nodeId: n.node_id,
              hostname,
              location: n.description?.auxiliary_details?.location ?? '',
              ed25519Key: n.description?.host_information?.keys?.ed25519 ?? '',
              exitIprAddress: n.description?.ip_packet_router?.address ?? '',
              buildVersion: n.description?.build_information?.build_version ?? '',
              isEntry,
              isExitIpr,
            });
          }
        }
      }

      const safeIpIndex: Record<string, NymNodeEntry> = Object.create(null);
      for (const [k, v] of ipIndexMap.entries()) {
        safeIpIndex[k] = v;
      }

      cache = {
        fetchedAt: Date.now(),
        totalNodes: nodes.length,
        gatewayHosts: Array.from(entryIpSet),
        ipIndex: safeIpIndex,
      };
    }

    return NextResponse.json(
      {
        ok: true,
        fetchedAt: cache.fetchedAt,
        totalNodes: cache.totalNodes,
        gatewayHostsCount: cache.gatewayHosts.length,
        gatewayHosts: cache.gatewayHosts,
        ipIndex: cache.ipIndex,
      },
      {
        headers: {
          'Cache-Control': 'public, s-maxage=60, stale-while-revalidate=120',
        },
      }
    );
  } catch (err) {
    return NextResponse.json(
      { ok: false, error: (err as Error).message },
      { status: 502 }
    );
  }
}
