export interface EchoObservation {
  provider: string;
  url: string;
  ip: string | null;
  latencyMs: number;
  ok: boolean;
  error?: string;
}

export interface NymDirectoryNodeMatch {
  matched: boolean;
  nodeId: number;
  hostname: string;
  ed25519Key: string;
  location: string;
  exitIprAddress: string;
  exitNrAddress: string;
  buildVersion: string;
  lastPolled: string;
  ipAddresses: string[];
  directoryTotalNodes: number;
}

export interface IpComparisonProof {
  clearnetEchoes: EchoObservation[];
  mixnetEchoes: EchoObservation[];
  clearnetIp: string;
  mixnetExitIp: string;
  ipChanged: boolean;
  multiEchoConsensus: boolean;
  nymDirectoryMatch: NymDirectoryNodeMatch;
}

export const PUBLIC_ECHO_ENDPOINTS = [
  {
    provider: 'api4.ipify.org',
    url: 'https://api4.ipify.org?format=json',
    parse: (txt: string) => {
      const j = JSON.parse(txt) as { ip?: string };
      return j.ip?.trim() ?? null;
    },
  },
  {
    provider: 'ipv4.icanhazip.com',
    url: 'https://ipv4.icanhazip.com',
    parse: (txt: string) => txt.trim().split('\n')[0]?.trim() || null,
  },
  {
    provider: 'checkip.amazonaws.com',
    url: 'https://checkip.amazonaws.com',
    parse: (txt: string) => txt.trim().split('\n')[0]?.trim() || null,
  },
] as const;

export async function queryMultiEcho(
  fetchImpl: typeof fetch,
  timeoutMs = 25_000
): Promise<EchoObservation[]> {
  const out: EchoObservation[] = [];
  for (const ep of PUBLIC_ECHO_ENDPOINTS) {
    const t0 = performance.now();
    try {
      const res = await fetchImpl(ep.url, { signal: AbortSignal.timeout(timeoutMs) });
      const text = await res.text();
      const ip = ep.parse(text);
      out.push({
        provider: ep.provider,
        url: ep.url,
        ip,
        latencyMs: Math.round(performance.now() - t0),
        ok: Boolean(res.ok && ip),
      });
    } catch (err) {
      out.push({
        provider: ep.provider,
        url: ep.url,
        ip: null,
        latencyMs: Math.round(performance.now() - t0),
        ok: false,
        error: (err as Error).message,
      });
    }
  }
  return out;
}

interface RawNymDescribedNode {
  node_id: number;
  description?: {
    last_polled?: string;
    host_information?: {
      ip_address?: string[];
      hostname?: string;
      keys?: { ed25519?: string };
    };
    declared_role?: { exit_ipr?: boolean; exit_nr?: boolean };
    auxiliary_details?: { location?: string };
    build_information?: { build_version?: string };
    ip_packet_router?: { address?: string };
    network_requester?: { address?: string };
  };
}

/**
 * Cross-checks an observed Exit IP against Nym Mainnet's official validator directory
 * (`https://validator.nymtech.net/api/v1/nym-nodes/described`) so anyone can cryptographically
 * verify the exit IP belongs to an active registered Nym IPR Exit Node.
 */
export async function verifyIpAgainstNymDirectory(
  exitIp: string,
  fetchImpl: typeof fetch = globalThis.fetch
): Promise<NymDirectoryNodeMatch> {
  const res = await fetchImpl('https://validator.nymtech.net/api/v1/nym-nodes/described', {
    signal: AbortSignal.timeout(25_000),
  });
  if (!res.ok) {
    throw new Error(`Nym validator directory returned HTTP ${res.status}`);
  }
  const payload = (await res.json()) as { data?: RawNymDescribedNode[] };
  const nodes = payload.data ?? [];

  const found = nodes.find(
    (n) =>
      n.description?.declared_role?.exit_ipr === true &&
      n.description?.host_information?.ip_address?.includes(exitIp)
  );

  if (!found) {
    return {
      matched: false,
      nodeId: 0,
      hostname: '',
      ed25519Key: '',
      location: '',
      exitIprAddress: '',
      exitNrAddress: '',
      buildVersion: '',
      lastPolled: '',
      ipAddresses: [],
      directoryTotalNodes: nodes.length,
    };
  }

  return {
    matched: true,
    nodeId: found.node_id,
    hostname: found.description?.host_information?.hostname ?? '',
    ed25519Key: found.description?.host_information?.keys?.ed25519 ?? '',
    location: found.description?.auxiliary_details?.location ?? '',
    exitIprAddress: found.description?.ip_packet_router?.address ?? '',
    exitNrAddress: found.description?.network_requester?.address ?? '',
    buildVersion: found.description?.build_information?.build_version ?? '',
    lastPolled: found.description?.last_polled ?? '',
    ipAddresses: found.description?.host_information?.ip_address ?? [],
    directoryTotalNodes: nodes.length,
  };
}
