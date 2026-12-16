import { NextResponse } from 'next/server';

export const dynamic = 'force-dynamic';

interface CachedDirectory {
  fetchedAt: number;
  totalNodes: number;
  gatewayHosts: string[];
  ipIndex: Record<
    string,
    {
      nodeId: number;
      hostname: string;
      location: string;
      ed25519Key: string;
      exitIprAddress: string;
      buildVersion: string;
    }
  >;
}

let cache: CachedDirectory | null = null;
const TTL_MS = 5 * 60 * 1000;

interface RawNymNode {
  node_id: number;
  description?: {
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

export async function GET(request: Request) {
  const { searchParams } = new URL(request.url);
  const lookupIp = searchParams.get('ip')?.trim() || '';

  try {
    if (!cache || Date.now() - cache.fetchedAt > TTL_MS) {
      const res = await fetch('https://validator.nymtech.net/api/v1/nym-nodes/described', {
        signal: AbortSignal.timeout(20_000),
        headers: { 'user-agent': 'GhostWire-DirectorySync/1.1' },
      });
      if (!res.ok) {
        throw new Error(`Nym validator directory HTTP ${res.status}`);
      }
      const json = (await res.json()) as { data?: RawNymNode[] };
      const nodes = json.data ?? [];
      const hostSet = new Set<string>();
      const ipIndex: CachedDirectory['ipIndex'] = {};

      for (const n of nodes) {
        const hostname = n.description?.host_information?.hostname?.trim() ?? '';
        const ips = n.description?.host_information?.ip_address ?? [];
        if (hostname) hostSet.add(hostname.toLowerCase());
        for (const ip of ips) {
          hostSet.add(ip.toLowerCase());
          ipIndex[ip] = {
            nodeId: n.node_id,
            hostname,
            location: n.description?.auxiliary_details?.location ?? '',
            ed25519Key: n.description?.host_information?.keys?.ed25519 ?? '',
            exitIprAddress: n.description?.ip_packet_router?.address ?? '',
            buildVersion: n.description?.build_information?.build_version ?? '',
          };
        }
      }

      cache = {
        fetchedAt: Date.now(),
        totalNodes: nodes.length,
        gatewayHosts: Array.from(hostSet),
        ipIndex,
      };
    }

    if (lookupIp) {
      const match = cache.ipIndex[lookupIp] ?? null;
      return NextResponse.json({
        ok: true,
        totalNodes: cache.totalNodes,
        lookupIp,
        matched: Boolean(match),
        node: match,
      });
    }

    return NextResponse.json({
      ok: true,
      fetchedAt: cache.fetchedAt,
      totalNodes: cache.totalNodes,
      gatewayHostsCount: cache.gatewayHosts.length,
      gatewayHosts: cache.gatewayHosts,
    });
  } catch (err) {
    return NextResponse.json(
      { ok: false, error: (err as Error).message },
      { status: 502 }
    );
  }
}
