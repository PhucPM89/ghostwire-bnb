#!/usr/bin/env node
/**
 * GhostWire v3.0 — Fail-Closed Nym Mixnet BNB Chain & opBNB AI Agent MCP Server
 *
 * Implements Model Context Protocol (MCP 2024-11-05 JSON-RPC 2.0 over stdio) so AI agents
 * (Claude Desktop, Cursor, Antigravity, OpenClaw) route EVERY BNB Chain RPC call over the
 * 5-hop Nym Sphinx mixnet with:
 *   - 9-Vector Fail-Closed Egress Firewall (0 silent clearnet fallback!)
 *   - k-Anonymous EIP-1186 Merkle-Patricia State-Proof Ring + Cross-RPC Header Quorum
 *   - Multi-Chain BNB Stack support: bsc-testnet (97), bsc-mainnet (56), opbnb-testnet (5611), opbnb-mainnet (204)
 */
import readline from 'node:readline';
import {
  BNB_NETWORKS,
  ERC8004_IDENTITY_REGISTRY_BSC,
  buildErc8004NymAgentCard,
  createGhostWireProvider,
  GhostWireEgressFirewall,
  openE2EAgentPayload,
  probeErc8004RegistryOverTransport,
  resolveErc8004AgentOverTransport,
  sealE2EAgentPayload,
  verifyEip1186AccountProof,
} from '../../ghostwire-sdk/dist/index.js';

export const MCP_PROTOCOL_VERSION = '2024-11-05';
export const SERVER_INFO = { name: 'ghostwire-bnb-nym-mcp', version: '6.0.0' };

export const MCP_TOOLS = [
  {
    name: 'ghostwire_list_networks',
    description: 'List all supported BNB Stack chains (BSC Testnet/Mainnet, opBNB Testnet/Mainnet) with disjoint Pool A (Proof/Read) and Pool B (Quorum/Broadcast) RPC topology.',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  },
  {
    name: 'ghostwire_verified_account',
    description: 'Query an EOA balance and nonce over Nym 5-hop mixnet using a k-Anonymous EIP-1186 eth_getProof decoy ring + Disjoint Cross-RPC stateRoot quorum + client-side Keccak-256 MPT verification.',
    inputSchema: {
      type: 'object',
      required: ['address'],
      properties: {
        address: { type: 'string', description: '0x-prefixed EVM address' },
        chain: {
          type: 'string',
          enum: ['bsc-testnet', 'bsc-mainnet', 'opbnb-testnet', 'opbnb-mainnet'],
          default: 'bsc-testnet',
        },
        kAnonymity: { type: 'integer', minimum: 2, maximum: 24, default: 8 },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'ghostwire_verify_mpt_proof',
    description: 'Offline cryptographic EIP-1186 Keccak-256 RLP Merkle-Patricia Trie verifier (detects 1-wei balance/nonce spoofing from hostile RPCs or compromised Nym exits).',
    inputSchema: {
      type: 'object',
      required: ['address', 'stateRoot', 'proof'],
      properties: {
        address: { type: 'string' },
        stateRoot: { type: 'string' },
        proof: { type: 'object' },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'ghostwire_firewall_status',
    description: 'Return live Fail-Closed Egress Firewall audit telemetry (blocked clearnet egress attempts & active allowed Nym gateway hosts).',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  },
  {
    name: 'ghostwire_build_erc8004_nym_card',
    description: 'Generate an ERC-8004 compliant AI-Agent Identity Registration JSON + inline base64 tokenURI exposing ONLY Nym 5-hop mixnet / SURB endpoints (zero HTTP IP leakage).',
    inputSchema: {
      type: 'object',
      required: ['name', 'description', 'nymAddress'],
      properties: {
        name: { type: 'string' },
        description: { type: 'string' },
        nymAddress: { type: 'string', description: 'Nym address (<id>.<enc>@<gateway>) or nym:// URI' },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'ghostwire_resolve_erc8004_agent',
    description: 'Resolve an ERC-8004 AI-Agent Identity from BNB Chain canonical registry 0x8004A818BFB912233c491871b3d84c89A494BD9e strictly over the Nym 5-hop mixnet and audit clearnet vs Nym endpoint exposure.',
    inputSchema: {
      type: 'object',
      properties: {
        agentId: { type: 'string', description: 'Optional ERC-8004 tokenId; omit to probe registry deployment metadata' },
        chain: {
          type: 'string',
          enum: ['bsc-testnet', 'bsc-mainnet'],
          default: 'bsc-testnet',
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'ghostwire_seal_agent_call',
    description: 'Encrypt an ERC-8004 agent payload using Ephemeral X25519 ECDH + HKDF-SHA256 + AES-256-GCM AEAD bound to recipient agent pubkey (prevents compromised Nym exit nodes from reading agent traffic).',
    inputSchema: {
      type: 'object',
      required: ['recipientPublicKeyHex', 'payload'],
      properties: {
        recipientPublicKeyHex: { type: 'string', description: 'Recipient 32-byte X25519 public key hex' },
        payload: { type: 'string', description: 'UTF-8 JSON or text payload to encrypt end-to-end' },
        aad: { type: 'string', description: 'Optional associated authenticated data (e.g. ERC-8004 agent URI)' },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'ghostwire_open_agent_call',
    description: 'Decrypt and authenticate an E2E X25519 + AES-256-GCM sealed ERC-8004 agent envelope using the recipient X25519 private key (detects 1-bit ciphertext or AAD tampering).',
    inputSchema: {
      type: 'object',
      required: ['recipientPrivateKeyHex', 'envelope'],
      properties: {
        recipientPrivateKeyHex: { type: 'string', description: 'Recipient 32-byte X25519 private key hex' },
        envelope: { type: 'object', description: 'SealedAgentEnvelope returned by ghostwire_seal_agent_call' },
        aad: { type: 'string', description: 'Optional associated authenticated data matching seal call' },
      },
      additionalProperties: false,
    },
  },
];

let firewallHandle = null;

export function ensureFirewallInstalled(allowedBootstrapHosts = []) {
  if (!firewallHandle) {
    firewallHandle = new GhostWireEgressFirewall({
      allowNymBootstrapExceptions: true,
      allowSameOrigin: false,
      allowedNymGatewayHosts: allowedBootstrapHosts,
    });
    firewallHandle.install();
  }
  return firewallHandle;
}

export async function handleMcpRequest(msg) {
  const id = msg?.id ?? null;
  const method = msg?.method;

  if (method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: MCP_PROTOCOL_VERSION,
        capabilities: { tools: {} },
        serverInfo: SERVER_INFO,
      },
    };
  }

  if (method === 'notifications/initialized') {
    return null;
  }

  if (method === 'tools/list') {
    return { jsonrpc: '2.0', id, result: { tools: MCP_TOOLS } };
  }

  if (method === 'tools/call') {
    const toolName = msg?.params?.name;
    const args = msg?.params?.arguments ?? {};
    try {
      let payload;
      if (toolName === 'ghostwire_list_networks') {
        payload = Object.values(BNB_NETWORKS).map((n) => ({
          key: n.key,
          chainId: n.chainId,
          name: n.name,
          proofRpcUrl: n.proofRpcUrl,
          quorumHeaderRpcUrl: n.quorumHeaderRpcUrl,
          broadcastRpcPool: n.broadcastRpcPool,
        }));
      } else if (toolName === 'ghostwire_verify_mpt_proof') {
        const res = verifyEip1186AccountProof(args.address, args.stateRoot, args.proof);
        payload = {
          ...res,
          nonce: res.nonce.toString(),
          balanceWei: res.balanceWei.toString(),
        };
      } else if (toolName === 'ghostwire_firewall_status') {
        const fw = ensureFirewallInstalled();
        payload = {
          active: true,
          failClosed: true,
          blockedClearnetAttempts: fw.getBlockedCount(),
        };
      } else if (toolName === 'ghostwire_build_erc8004_nym_card') {
        payload = buildErc8004NymAgentCard({
          name: String(args.name),
          description: String(args.description),
          nymAddress: String(args.nymAddress),
        });
      } else if (toolName === 'ghostwire_resolve_erc8004_agent') {
        const chain = args.chain ?? 'bsc-testnet';
        const client = createGhostWireProvider({ chain });
        await client.connectMixnet();
        try {
          const rpcCall = (m, p) => client.readRpcCall(m, p);
          if (args.agentId !== undefined && args.agentId !== null && String(args.agentId).length > 0) {
            payload = await resolveErc8004AgentOverTransport(rpcCall, String(args.agentId), ERC8004_IDENTITY_REGISTRY_BSC);
          } else {
            payload = await probeErc8004RegistryOverTransport(rpcCall, ERC8004_IDENTITY_REGISTRY_BSC);
          }
        } finally {
          await client.disconnect();
        }
      } else if (toolName === 'ghostwire_verified_account') {
        const chain = args.chain ?? 'bsc-testnet';
        const k = args.kAnonymity ?? 8;
        const client = createGhostWireProvider({ chain, kAnonymity: k });
        await client.connectMixnet();
        try {
          const out = await client.getKAnonymousVerifiedAccount(args.address);
          payload = {
            chain,
            address: out.address,
            blockNumber: out.blockNumber,
            blockHash: out.blockHash,
            stateRoot: out.stateRoot,
            verified: out.mpt.verified,
            balanceWei: out.mpt.balanceWei.toString(),
            nonce: out.mpt.nonce.toString(),
            proofDepth: out.mpt.proofDepth,
            kAnonymity: out.ring.k,
            crossRpcQuorumAgreed: out.crossRpcQuorumAgreed,
            endpointsDisjoint: out.endpointsDisjoint,
            totalMixnetMs: out.totalMixnetMs,
          };
        } finally {
          await client.disconnect();
        }
      } else if (toolName === 'ghostwire_seal_agent_call') {
        const envelope = await sealE2EAgentPayload(
          String(args.recipientPublicKeyHex),
          args.aad ? String(args.aad) : 'ghostwire:erc8004:v6',
          args.payload
        );
        payload = { scheme: 'X25519-HKDF-SHA256-AES-256-GCM', envelope };
      } else if (toolName === 'ghostwire_open_agent_call') {
        const plaintext = await openE2EAgentPayload(
          String(args.recipientPrivateKeyHex),
          args.envelope
        );
        payload = { authenticated: true, plaintext };
      } else {
        return {
          jsonrpc: '2.0',
          id,
          error: { code: -32601, message: `Unknown tool: ${toolName}` },
        };
      }

      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
          isError: false,
        },
      };
    } catch (err) {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: JSON.stringify({ error: err instanceof Error ? err.message : String(err) }) }],
          isError: true,
        },
      };
    }
  }

  return {
    jsonrpc: '2.0',
    id,
    error: { code: -32601, message: `Method not found: ${method}` },
  };
}

// Run stdio JSON-RPC loop only when invoked directly as CLI
if (import.meta.url === `file://${process.argv[1]?.replace(/\\/g, '/')}` || process.argv[1]?.endsWith('server.mjs')) {
  const rl = readline.createInterface({ input: process.stdin, terminal: false });
  rl.on('line', async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const req = JSON.parse(trimmed);
      const res = await handleMcpRequest(req);
      if (res) process.stdout.write(JSON.stringify(res) + '\n');
    } catch (err) {
      process.stdout.write(
        JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: String(err) } }) + '\n'
      );
    }
  });
}
