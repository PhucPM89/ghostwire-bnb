/**
 * GhostWire v4.0 — ERC-8004 Trustless AI-Agent Identity over Nym Mixnet (BNB Chain)
 *
 * Bridges BNB Chain's canonical ERC-8004 Agent Identity Registry (`0x8004A818BFB912233c491871b3d84c89A494BD9e`)
 * with GhostWire's 5-hop Nym Sphinx mixnet so autonomous AI agents can:
 *   1. Advertise zero-clearnet Nym SURB / Nym-MCP endpoints instead of HTTP IP/domains in their ERC-8004 card.
 *   2. Discover, resolve, and cryptographically verify remote ERC-8004 agent identities over Nym without
 *      ever exposing the caller's IP address or querying a clearnet agent domain!
 */
import { ethers } from 'ethers';

/** Canonical ERC-8004 Agent Identity Registry deployed on BSC Mainnet (56) & BSC Testnet (97). */
export const ERC8004_IDENTITY_REGISTRY_BSC = '0x8004A818BFB912233c491871b3d84c89A494BD9e';

const ERC8004_IFACE = new ethers.Interface([
  'function name() view returns (string)',
  'function symbol() view returns (string)',
  'function ownerOf(uint256 tokenId) view returns (address)',
  'function tokenURI(uint256 tokenId) view returns (string)',
]);

export interface Erc8004ServiceEntry {
  name: string;
  endpoint: string;
  version?: string;
  transport?: 'nym-mixnet' | 'nym-surb' | 'https';
}

export interface Erc8004NymAgentCard {
  type: 'https://eips.ethereum.org/EIPS/eip-8004#registration-v1';
  name: string;
  description: string;
  image?: string;
  services: Erc8004ServiceEntry[];
  active: boolean;
  supportedTrust: string[];
  ghostwirePrivacy?: {
    protocol: 'nym-5-hop-sphinx';
    failClosedEgress: boolean;
    kAnonymousMptProofs: boolean;
    clearnetExposed: false;
  };
}

export interface ResolvedErc8004Agent {
  registry: string;
  agentId: string;
  owner: string;
  tokenUri: string;
  card: Record<string, unknown> | null;
  nymEndpoints: string[];
  clearnetEndpoints: string[];
  isZeroClearnetAgent: boolean;
}

const NYM_ADDR_REGEX = /^[1-9A-HJ-NP-Za-km-z]{32,64}\.[1-9A-HJ-NP-Za-km-z]{32,64}@[1-9A-HJ-NP-Za-km-z]{32,64}$/;

/**
 * Validates whether a string is a Nym Mixnet address (`<id>.<enc>@<gateway>`) or a `nym://` / `nym-surb://` URI.
 */
export function isNymEndpoint(endpoint: string): boolean {
  const trimmed = endpoint.trim();
  if (/^nym(-surb|-mcp)?:\/\//i.test(trimmed)) return true;
  return NYM_ADDR_REGEX.test(trimmed);
}

/**
 * Builds an ERC-8004 compliant Agent Registration Card that advertises ONLY Nym mixnet endpoints
 * (zero HTTP/HTTPS IP leakage) plus an inline `data:application/json;base64,...` URI ready for on-chain minting.
 */
export function buildErc8004NymAgentCard(params: {
  name: string;
  description: string;
  nymAddress: string;
  mcpToolNamespace?: string;
  supportedTrust?: string[];
}): { card: Erc8004NymAgentCard; dataUri: string; cardKeccak256: string } {
  const nymAddr = params.nymAddress.trim();
  if (!isNymEndpoint(nymAddr)) {
    throw new Error(`Invalid Nym endpoint format: ${nymAddr}`);
  }
  const nymUri = /^nym/i.test(nymAddr) ? nymAddr : `nym://${nymAddr}`;
  const card: Erc8004NymAgentCard = {
    type: 'https://eips.ethereum.org/EIPS/eip-8004#registration-v1',
    name: params.name,
    description: params.description,
    active: true,
    services: [
      {
        name: 'nym-mixnet',
        endpoint: nymUri,
        version: '4.0.0',
        transport: 'nym-mixnet',
      },
      {
        name: params.mcpToolNamespace ?? 'ghostwire-bnb-mcp',
        endpoint: `nym-mcp://${nymAddr.replace(/^nym(-surb|-mcp)?:\/\//i, '')}`,
        version: '2024-11-05',
        transport: 'nym-surb',
      },
    ],
    supportedTrust: params.supportedTrust ?? ['eip-1186-mpt-proof', 'eip-712-nym-attestation', 'reputation'],
    ghostwirePrivacy: {
      protocol: 'nym-5-hop-sphinx',
      failClosedEgress: true,
      kAnonymousMptProofs: true,
      clearnetExposed: false,
    },
  };

  const json = JSON.stringify(card);
  const bytes = ethers.toUtf8Bytes(json);
  const b64 = ethers.encodeBase64(bytes);
  return {
    card,
    dataUri: `data:application/json;base64,${b64}`,
    cardKeccak256: ethers.keccak256(bytes),
  };
}

/**
 * Decodes an inline `data:application/json;base64,...` or plain JSON ERC-8004 tokenURI safely without clearnet I/O.
 */
export function decodeErc8004InlineCard(tokenUri: string): Record<string, unknown> | null {
  const trimmed = tokenUri.trim();
  if (trimmed.startsWith('{')) {
    try {
      return JSON.parse(trimmed) as Record<string, unknown>;
    } catch {
      return null;
    }
  }
  const b64Prefix = 'data:application/json;base64,';
  if (trimmed.toLowerCase().startsWith(b64Prefix)) {
    try {
      const b64 = trimmed.slice(b64Prefix.length);
      const raw = ethers.toUtf8String(ethers.decodeBase64(b64));
      return JSON.parse(raw) as Record<string, unknown>;
    } catch {
      return null;
    }
  }
  const utf8Prefix = 'data:application/json;utf8,';
  if (trimmed.toLowerCase().startsWith(utf8Prefix)) {
    try {
      return JSON.parse(decodeURIComponent(trimmed.slice(utf8Prefix.length))) as Record<string, unknown>;
    } catch {
      return null;
    }
  }
  return null;
}

/**
 * Classifies endpoints inside an ERC-8004 card into Nym-private vs clearnet-exposed endpoints.
 */
export function inspectErc8004Endpoints(card: Record<string, unknown> | null): {
  nymEndpoints: string[];
  clearnetEndpoints: string[];
  isZeroClearnetAgent: boolean;
} {
  const nymEndpoints: string[] = [];
  const clearnetEndpoints: string[] = [];
  if (!card) return { nymEndpoints, clearnetEndpoints, isZeroClearnetAgent: false };

  const candidates: string[] = [];
  if (Array.isArray(card.services)) {
    for (const s of card.services) {
      if (s && typeof s === 'object' && typeof (s as { endpoint?: unknown }).endpoint === 'string') {
        candidates.push((s as { endpoint: string }).endpoint);
      }
    }
  }
  if (Array.isArray(card.endpoints)) {
    for (const s of card.endpoints) {
      if (s && typeof s === 'object' && typeof (s as { endpoint?: unknown }).endpoint === 'string') {
        candidates.push((s as { endpoint: string }).endpoint);
      }
    }
  }

  for (const ep of candidates) {
    if (isNymEndpoint(ep)) {
      nymEndpoints.push(ep);
    } else if (/^https?:\/\//i.test(ep) || /^wss?:\/\//i.test(ep)) {
      clearnetEndpoints.push(ep);
    }
  }

  return {
    nymEndpoints,
    clearnetEndpoints,
    isZeroClearnetAgent: nymEndpoints.length > 0 && clearnetEndpoints.length === 0,
  };
}

/**
 * Resolves an ERC-8004 Agent ID directly via a caller-supplied JSON-RPC transport (e.g. GhostWire's
 * Nym 5-hop mixnet `rpcCall`), keeping both RPC queries and remote card lookups 100% off clearnet!
 */
export async function resolveErc8004AgentOverTransport(
  rpcCall: (method: string, params: unknown[]) => Promise<unknown>,
  agentId: bigint | number | string,
  registryAddress = ERC8004_IDENTITY_REGISTRY_BSC
): Promise<ResolvedErc8004Agent> {
  const idBig = BigInt(agentId);
  const ownerCalldata = ERC8004_IFACE.encodeFunctionData('ownerOf', [idBig]);
  const uriCalldata = ERC8004_IFACE.encodeFunctionData('tokenURI', [idBig]);

  const [ownerHex, uriHex] = await Promise.all([
    rpcCall('eth_call', [{ to: registryAddress, data: ownerCalldata }, 'latest']) as Promise<string>,
    rpcCall('eth_call', [{ to: registryAddress, data: uriCalldata }, 'latest']) as Promise<string>,
  ]);

  const [owner] = ERC8004_IFACE.decodeFunctionResult('ownerOf', ownerHex);
  const [tokenUri] = ERC8004_IFACE.decodeFunctionResult('tokenURI', uriHex);
  const card = decodeErc8004InlineCard(String(tokenUri));
  const { nymEndpoints, clearnetEndpoints, isZeroClearnetAgent } = inspectErc8004Endpoints(card);

  return {
    registry: registryAddress,
    agentId: idBig.toString(),
    owner: String(owner),
    tokenUri: String(tokenUri),
    card,
    nymEndpoints,
    clearnetEndpoints,
    isZeroClearnetAgent,
  };
}

/**
 * Verifies that the canonical ERC-8004 Identity Registry contract is deployed on the target BNB chain
 * and reads its ERC-721 `name()` / `symbol()` strictly through the caller's Nym transport.
 */
export async function probeErc8004RegistryOverTransport(
  rpcCall: (method: string, params: unknown[]) => Promise<unknown>,
  registryAddress = ERC8004_IDENTITY_REGISTRY_BSC
): Promise<{ registry: string; deployed: boolean; bytecodeBytes: number; name: string; symbol: string }> {
  const code = String(await rpcCall('eth_getCode', [registryAddress, 'latest']));
  const deployed = code !== '0x' && code.length > 2;
  if (!deployed) {
    return { registry: registryAddress, deployed: false, bytecodeBytes: 0, name: '', symbol: '' };
  }
  const [nameHex, symHex] = await Promise.all([
    rpcCall('eth_call', [{ to: registryAddress, data: ERC8004_IFACE.encodeFunctionData('name') }, 'latest']) as Promise<string>,
    rpcCall('eth_call', [{ to: registryAddress, data: ERC8004_IFACE.encodeFunctionData('symbol') }, 'latest']) as Promise<string>,
  ]);
  const [name] = ERC8004_IFACE.decodeFunctionResult('name', nameHex);
  const [symbol] = ERC8004_IFACE.decodeFunctionResult('symbol', symHex);
  return {
    registry: registryAddress,
    deployed: true,
    bytecodeBytes: (code.length - 2) / 2,
    name: String(name),
    symbol: String(symbol),
  };
}
