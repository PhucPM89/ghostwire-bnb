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

const IP_LITERAL_RE = /^(?:(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]{3,39})$/;
const VALID_FQDN_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$/;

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

        // Red-Team v2.0 Fix [HIGH-3]: Only allowlist bonded declared_role.entry === true gateways
        // (IP literals + validated FQDNs for TLS SNI `wss://<entry-gateway>:9000|9001`, never unbonded hosts or RPCs).
        if (isEntry && hostname && VALID_FQDN_RE.test(hostname) && !hostname.includes('bnbchain') && !hostname.includes('publicnode') && !hostname.includes('drpc')) {
          entryIpSet.add(hostname);
        }

        for (const rawIp of ips) {
          const ip = rawIp.trim().toLowerCase();
          if (!IP_LITERAL_RE.test(ip)) continue;
          if (isEntry) {
            entryIpSet.add(ip);
          }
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
