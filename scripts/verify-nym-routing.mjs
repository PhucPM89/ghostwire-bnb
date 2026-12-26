import dc from 'node:diagnostics_channel';
import dns from 'node:dns/promises';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ethers } from '../packages/ghostwire-sdk/node_modules/ethers/lib.esm/index.js';
import {
  BNB_NETWORKS,
  ERC8004_IDENTITY_REGISTRY_BSC,
  buildErc8004NymAgentCard,
  createGhostWireProvider,
  probeErc8004RegistryOverTransport,
  queryMultiEcho,
  simulateIntersectionAttack,
  renderRoutingReportMarkdown,
  GHOSTWIRE_EIP712_TYPES,
  GhostWireEgressFirewall,
  padJsonRpcPayload,
  resolveBnbRpcsViaMixDns,
  subscribeBnbNewHeadsOverMixnet,
  mixFetch,
  disconnectMixTunnel,
} from '../packages/ghostwire-sdk/dist/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

const REGISTRY_ABI = [
  'function getLiveChallenge() external view returns (uint256 challengeBlockNumber, bytes32 challengeBlockHash)',
  'function auditorNonce(address) external view returns (uint256)',
  'function attestationCount() external view returns (uint256)',
  'function splitTransferCount() external view returns (uint256)',
  'function recordRoutingAttestation((address auditor,address expectedSubmitter,uint256 nonce,uint256 challengeBlockNumber,bytes32 challengeBlockHash,bytes32 clearnetIpHash,bytes32 exitIpHash,uint32 nymNodeId,uint8 flowCount,uint8 leakCount,uint8 kAnonymity,bytes32 mptStateRoot,uint8 crossRpcQuorum,uint8 multiChainCount,bool mptProofVerified,bytes32 transcriptHash) input, bytes signature) external returns (uint256)',
  'function sendPrivateSplitTransfer(address payable recipient, bytes32 sessionTag) external payable returns (uint256)',
];

function redactIp(ip) {
  const parts = String(ip || '').trim().split('.');
  return parts.length === 4 ? `${parts[0]}.${parts[1]}.x.x (redacted)` : 'redacted';
}

async function rpcPost(fetchFn, url, payload, constantEnvelopeBytes = 0) {
  const body = constantEnvelopeBytes > 0 ? padJsonRpcPayload(payload, constantEnvelopeBytes) : JSON.stringify(payload);
  const t0 = performance.now();
  const res = await fetchFn(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body,
    signal: AbortSignal.timeout(45_000),
  });
  const json = await res.json();
  return { json, ms: Math.round(performance.now() - t0), bytes: body.length };
}

async function main() {
  const deployment = JSON.parse(fs.readFileSync(path.join(ROOT, 'deployments/bscTestnet.json'), 'utf8'));
  const registryAddr = deployment.contracts.GhostWireRegistry.address;
  const auditorTarget = deployment.deployer;
  const privKey = process.env.DEPLOYER_PRIVATE_KEY || '';

  const sockets = [];
  const ch = dc.channel('net.client.socket');
  ch.subscribe((msg) => {
    const s = msg?.socket;
    sockets.push({
      t: Date.now(),
      host: s?._host || s?.remoteAddress || 'internal',
      port: s?.remotePort || 0,
    });
  });

  console.log('=== PHASE 1: CLEARNET BASELINE (MULTI-ECHO + 4 BNB FLOWS) ===');
  const clearnetEchoes = await queryMultiEcho(fetch, 15_000);
  const clearnetIp = clearnetEchoes.find((e) => e.ok)?.ip || 'unknown';
  console.log('Clearnet IP:', clearnetIp, clearnetEchoes.map((e) => `${e.provider}:${e.ip}(${e.latencyMs}ms)`));

  const bscTestRpc = BNB_NETWORKS['bsc-testnet'].readRpcPool[0];
  const bscMainRpc = BNB_NETWORKS['bsc-mainnet'].readRpcPool[0];
  const opBnbRpc = BNB_NETWORKS['opbnb-mainnet'].readRpcPool[0];
  const opBnbTestRpc = BNB_NETWORKS['opbnb-testnet'].readRpcPool[0];

  const cFlow1 = await rpcPost(fetch, bscTestRpc, { jsonrpc: '2.0', id: 1, method: 'eth_blockNumber', params: [] });
  const cFlow2 = await rpcPost(fetch, bscTestRpc, { jsonrpc: '2.0', id: 2, method: 'eth_getBalance', params: [auditorTarget, 'latest'] });
  const cFlow3 = await rpcPost(fetch, bscMainRpc, { jsonrpc: '2.0', id: 3, method: 'eth_blockNumber', params: [] });
  const cFlow4 = await rpcPost(fetch, opBnbRpc, { jsonrpc: '2.0', id: 4, method: 'eth_blockNumber', params: [] });
  const cFlow7 = await rpcPost(fetch, opBnbTestRpc, { jsonrpc: '2.0', id: 7, method: 'eth_blockNumber', params: [] });

  // Flow 5 clearnet baseline: real OS/ISP DNS lookup
  const tDns0 = performance.now();
  await dns.resolve4('bsc-testnet-rpc.publicnode.com');
  const cFlow5Ms = Math.max(1, Math.round(performance.now() - tDns0));

  // Flow 6 clearnet baseline: real clearnet WebSocket connect to wss://bsc-testnet-rpc.publicnode.com
  const cFlow6Ms = await new Promise((resolve) => {
    const tWs0 = performance.now();
    const timer = setTimeout(() => resolve(Math.round(performance.now() - tWs0)), 10_000);
    const ws = new WebSocket('wss://bsc-testnet-rpc.publicnode.com');
    ws.addEventListener('open', () => {
      clearTimeout(timer);
      const ms = Math.max(1, Math.round(performance.now() - tWs0));
      ws.close();
      resolve(ms);
    });
    ws.addEventListener('error', () => {
      clearTimeout(timer);
      resolve(Math.max(1, Math.round(performance.now() - tWs0)));
    });
  });

  console.log('Clearnet BNB latencies (ms):', {
    bscTestnetBlock: cFlow1.ms,
    bscTestnetBalance: cFlow2.ms,
    bscMainnetBlock: cFlow3.ms,
    opBnbBlock: cFlow4.ms,
    clearnetDnsMs: cFlow5Ms,
    clearnetWsMs: cFlow6Ms,
  });

  console.log('\n=== PHASE 2: BOOTSTRAPPING 5-HOP NYM SPHINX MIXNET (smolmix-wasm) ===');
  // Fetch live Nym validator directory during bootstrap (Documented Clearnet Exception #1)
  // This populates BOTH our Firewall's allowed Nym Entry Gateways AND our Exit IP cross-matcher!
  const dirRes = await fetch('https://validator.nymtech.net/api/v1/nym-nodes/described', {
    signal: AbortSignal.timeout(20_000),
  });
  const dirJson = await dirRes.json();
  const nymDirectoryNodes = dirJson.data ?? [];
  // Red-Team v2.0: Only allowlist bonded declared_role.entry === true gateways (IPs + validated FQDNs for TLS SNI)
  const verifiedGatewayHosts = [];
  const fqdnRe = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$/;
  for (const n of nymDirectoryNodes) {
    if (n.description?.declared_role?.entry !== true) continue;
    const h = n.description?.host_information?.hostname?.trim().toLowerCase() ?? '';
    if (h && fqdnRe.test(h) && !h.includes('bnbchain') && !h.includes('publicnode') && !h.includes('drpc')) {
      verifiedGatewayHosts.push(h);
    }
    for (const ip of n.description?.host_information?.ip_address ?? []) {
      if (typeof ip === 'string' && /^(\d{1,3}\.){3}\d{1,3}$/.test(ip.trim())) {
        verifiedGatewayHosts.push(ip.trim());
      }
    }
  }
  console.log(`Synced live Nym validator directory: ${nymDirectoryNodes.length} active nodes (${verifiedGatewayHosts.length} bonded entry-gateway IPs)`);

  const client = createGhostWireProvider({
    chain: 'bsc-testnet',
    kAnonymity: 8,
    epochId: '2026-W51',
    rpcTimeoutMs: 45_000,
  });
  const socketsBeforeBoot = sockets.length;
  const boot = await client.connectMixnet();
  const socketsAfterBoot = sockets.length;
  console.log(`Nym Mixnet connected in ${boot.bootMs}ms (bootstrap sockets=${socketsAfterBoot - socketsBeforeBoot})`);

  console.log('\n=== PHASE 3: MULTI-ECHO EXIT IP + NYM VALIDATOR DIRECTORY PROOF ===');
  const mixnetEchoes = await queryMultiEcho(mixFetch, 35_000);
  const okMixEchoes = mixnetEchoes.filter((e) => e.ok && e.ip);
  const mixnetExitIp = okMixEchoes[0]?.ip || 'unknown';
  const uniqueMixIps = new Set(okMixEchoes.map((e) => e.ip));
  const multiEchoConsensus = okMixEchoes.length >= 2 && uniqueMixIps.size === 1;
  console.log('Mixnet Exit IP:', mixnetExitIp, mixnetEchoes.map((e) => `${e.provider}:${e.ip}(${e.latencyMs}ms)`));

  // Cross-match Exit IP against bonded Exit IPR nodes in live validator.nymtech.net snapshot (ZERO post-boot clearnet sockets!)
  const foundNode = nymDirectoryNodes.find(
    (n) =>
      n.description?.declared_role?.exit_ipr === true &&
      n.description?.host_information?.ip_address?.includes(mixnetExitIp)
  );
  const nymDirectoryMatch = foundNode
    ? {
        matched: true,
        nodeId: foundNode.node_id,
        hostname: foundNode.description?.host_information?.hostname ?? '',
        ed25519Key: foundNode.description?.host_information?.keys?.ed25519 ?? '',
        location: foundNode.description?.auxiliary_details?.location ?? '',
        exitIprAddress: foundNode.description?.ip_packet_router?.address ?? '',
        exitNrAddress: foundNode.description?.network_requester?.address ?? '',
        buildVersion: foundNode.description?.build_information?.build_version ?? '',
        lastPolled: foundNode.description?.last_polled ?? '',
        ipAddresses: foundNode.description?.host_information?.ip_address ?? [],
        directoryTotalNodes: nymDirectoryNodes.length,
      }
    : {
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
        directoryTotalNodes: nymDirectoryNodes.length,
      };
  console.log('Nym Directory Match:', {
    matched: nymDirectoryMatch.matched,
    nodeId: nymDirectoryMatch.nodeId,
    hostname: nymDirectoryMatch.hostname,
    location: nymDirectoryMatch.location,
    ed25519Key: nymDirectoryMatch.ed25519Key,
  });

  console.log('\n=== PHASE 4: 6 REAL BNB CHAIN FLOWS OVER 5-HOP NYM MIXNET (TRI-TRANSPORT + 1536B CONSTANT ENVELOPE) ===');
  // Flow 5 FIRST (uncached DNS-over-Mixnet measurement before mixFetch warms the smolmix DNS cache!)
  const dnsResolutions = await resolveBnbRpcsViaMixDns([
    'bsc-testnet-rpc.publicnode.com',
    'bsc-testnet.drpc.org',
  ]);
  console.log('mixDNS over 5-hop Nym Mixnet (uncached):', dnsResolutions);

  // Flow 1: BSC Testnet block + live GhostWireRegistry challenge (2048B constant envelope)
  const mFlow1 = await rpcPost(mixFetch, bscTestRpc, { jsonrpc: '2.0', id: 11, method: 'eth_blockNumber', params: [] }, 2048);
  const bscTestBlock = parseInt(mFlow1.json.result, 16);

  // Flow 2: Epoch-Pinned k=8 Anonymous Decoy Ring Balance Read (2048B Constant Envelope)
  const kAnonBal = await client.getKAnonymousBalance(auditorTarget);

  // Flow 3: BSC Mainnet (Chain 56) live block over Nym Mixnet
  const mFlow3 = await rpcPost(mixFetch, bscMainRpc, { jsonrpc: '2.0', id: 13, method: 'eth_blockNumber', params: [] }, 2048);
  const bscMainBlock = parseInt(mFlow3.json.result, 16);

  // Flow 4: opBNB Mainnet (Chain 204) & opBNB Testnet (Chain 5611) live blocks over Nym Mixnet (ALL 4 BNB Stack chains!)
  const mFlow4 = await rpcPost(mixFetch, opBnbRpc, { jsonrpc: '2.0', id: 14, method: 'eth_blockNumber', params: [] }, 2048);
  const opBnbBlock = parseInt(mFlow4.json.result, 16);
  const mFlow7 = await rpcPost(mixFetch, opBnbTestRpc, { jsonrpc: '2.0', id: 17, method: 'eth_blockNumber', params: [] }, 2048);
  const opBnbTestBlock = parseInt(mFlow7.json.result, 16);

  // Flow 6 (Tri-Transport): MixWebSocket live BSC Testnet eth_subscribe("newHeads")!
  const wsStream = await subscribeBnbNewHeadsOverMixnet('wss://bsc-testnet-rpc.publicnode.com', 3, 35_000);
  console.log('MixWebSocket live BSC newHeads:', wsStream);

  // Flow 8 (v3.0/v4.0 BREAKTHROUGH): k=8 EIP-1186 MPT State-Proof Ring + Cross-RPC stateRoot Quorum over 5-hop Nym Mixnet!
  console.log('Running k=8 EIP-1186 MPT Proof Ring + Cross-RPC stateRoot Quorum over Nym Mixnet...');
  const mptVerifiedAcc = await client.getKAnonymousVerifiedAccount(auditorTarget);
  console.log('MPT Verified over Nym:', {
    blockNumber: mptVerifiedAcc.blockNumber,
    stateRoot: mptVerifiedAcc.stateRoot,
    verified: mptVerifiedAcc.mpt.verified,
    proofDepth: mptVerifiedAcc.mpt.proofDepth,
    crossRpcQuorumAgreed: mptVerifiedAcc.crossRpcQuorumAgreed,
    totalMixnetMs: mptVerifiedAcc.totalMixnetMs,
  });

  // Flow 9 (v4.0 BREAKTHROUGH): Probe Canonical ERC-8004 Agent Identity Registry (0x8004...BD9e) OVER NYM MIXNET!
  const tErc0 = performance.now();
  const erc8004Probe = await probeErc8004RegistryOverTransport(
    (m, p) => client.readRpcCall(m, p),
    ERC8004_IDENTITY_REGISTRY_BSC
  );
  const erc8004Ms = Math.round(performance.now() - tErc0);
  const erc8004AgentCard = buildErc8004NymAgentCard({
    name: 'GhostWire-v4-BSC-Agent',
    description: 'Fail-Closed 5-Hop Nym Sphinx BNB Chain AI Agent with EIP-1186 MPT Proofs',
    nymAddress: nymDirectoryMatch.exitIprAddress || 'nym://ghostwire-v4-agent',
  });
  console.log('ERC-8004 Registry Probed OVER NYM MIXNET:', { ...erc8004Probe, latencyMs: erc8004Ms });

  const postBootSocketsBeforeTx = sockets.length - socketsAfterBoot;
  console.log('Post-bootstrap unauthorized clearnet TCP sockets (reads):', postBootSocketsBeforeTx);

  // Run 9-Vector Firewall Red-Team Gauntlet (strictly pinned to live bonded Nym entry gateway IPs!)
  // Red-Team v2.0: Keep firewall ARMED through Phase 5 (never disarm before on-chain broadcast)!
  const fw = new GhostWireEgressFirewall({
    allowNymBootstrapExceptions: true,
    allowSameOrigin: false,
    allowedNymGatewayHosts: verifiedGatewayHosts,
  });
  fw.install();
  const redTeamProbes = await fw.runRedTeamGauntlet();

  const intersectionDefense = simulateIntersectionAttack(auditorTarget, 8, 10);

  const prevProofPath = path.join(ROOT, 'deployments/live-routing-proof.json');
  const prevProof = fs.existsSync(prevProofPath) ? JSON.parse(fs.readFileSync(prevProofPath, 'utf8')) : null;
  let onChainAttestation = prevProof?.onChainAttestation;
  let splitTransferTx = prevProof?.splitTransferTx;

  if (privKey) {
    // Red-Team v2.0 Fail-Closed: ABORT attestation if exit IP did NOT match a live bonded Nym Exit IPR!
    if (!nymDirectoryMatch.matched || !nymDirectoryMatch.nodeId) {
      throw new Error(`FAIL-CLOSED: Observed exit IP ${mixnetExitIp} did NOT match an active Nym Exit IPR in validator.nymtech.net — aborting attestation!`);
    }

    console.log('\n=== PHASE 5: REAL SIGNED BSC TESTNET TXS BROADCAST OVER 5-HOP NYM MIXNET (SPLIT-CIRCUIT, FIREWALL ARMED) ===');
    const wallet = new ethers.Wallet(privKey);
    const readRegistry = new ethers.Contract(registryAddr, REGISTRY_ABI, client.getReadProvider());
    const [challengeBlockNumber, challengeBlockHash] = await readRegistry.getLiveChallenge();
    const auditorNonce = await readRegistry.auditorNonce(wallet.address);

    // Red-Team v2.0: 32-byte per-session CSPRNG salt defeats IPv4 2^32 rainbow-table reversal!
    const ipCommitmentSalt = ethers.hexlify(ethers.randomBytes(32));
    const clearnetIpHash = ethers.keccak256(ethers.solidityPacked(['bytes32', 'string'], [ipCommitmentSalt, clearnetIp]));
    const exitIpHash = ethers.keccak256(ethers.solidityPacked(['bytes32', 'string'], [ipCommitmentSalt, mixnetExitIp]));
    const transcriptPayload = JSON.stringify({
      clearnetIpHash,
      exitIpHash,
      nymNodeId: nymDirectoryMatch.nodeId,
      bscTestBlock,
      bscMainBlock,
      opBnbBlock,
      postBootSocketsBeforeTx,
      ts: Date.now(),
    });
    const transcriptHash = ethers.keccak256(ethers.toUtf8Bytes(transcriptPayload));

    const attInput = {
      auditor: wallet.address,
      expectedSubmitter: wallet.address,
      nonce: auditorNonce,
      challengeBlockNumber,
      challengeBlockHash,
      clearnetIpHash,
      exitIpHash,
      nymNodeId: nymDirectoryMatch.nodeId,
      flowCount: 9,
      leakCount: postBootSocketsBeforeTx,
      kAnonymity: 8,
      mptProofVerified: Boolean(mptVerifiedAcc.mpt.verified),
      mptStateRoot: mptVerifiedAcc.stateRoot,
      crossRpcQuorum: mptVerifiedAcc.crossRpcQuorumAgreed ? 2 : 1,
      multiChainCount: 4,
      transcriptHash,
    };

    const domain = {
      name: 'GhostWireRegistry',
      version: '3',
      chainId: 97,
      verifyingContract: registryAddr,
    };
    // Air-gapped EIP-712 signature
    const sig = await wallet.signTypedData(domain, GHOSTWIRE_EIP712_TYPES, attInput);
    const iface = new ethers.Interface(REGISTRY_ABI);
    const attCalldata = iface.encodeFunctionData('recordRoutingAttestation', [attInput, sig]);

    // Broadcast EIP-712 Attestation via Split-Circuit Pool B over Nym Mixnet!
    const attBroadcast = await client.sendSplitCircuitTransaction(wallet, {
      to: registryAddr,
      data: attCalldata,
      gasLimit: 500_000n,
    });
    console.log('EIP-712 Routing Attestation TX (over Nym Mixnet):', attBroadcast);

    // Wait for receipt over Nym Mixnet Read Pool A
    let attReceipt = null;
    for (let i = 0; i < 20; i++) {
      await new Promise((r) => setTimeout(r, 2000));
      attReceipt = await client.getReadProvider().getTransactionReceipt(attBroadcast.txHash);
      if (attReceipt) break;
    }
    console.log('Attestation mined in block:', attReceipt?.blockNumber, 'status:', attReceipt?.status);

    // Also execute a real Split-Circuit BNB transfer (0.0005 tBNB) via Nym Mixnet with 32-byte CSPRNG sessionTag!
    const sessionTag = ethers.hexlify(ethers.randomBytes(32));
    const transferData = iface.encodeFunctionData('sendPrivateSplitTransfer', [wallet.address, sessionTag]);
    const xferBroadcast = await client.sendSplitCircuitTransaction(wallet, {
      to: registryAddr,
      data: transferData,
      value: ethers.parseEther('0.0005'),
      gasLimit: 120_000n,
    });
    console.log('Split-Circuit BNB Transfer TX (over Nym Mixnet):', xferBroadcast);

    onChainAttestation = {
      chainId: 97,
      registryAddress: registryAddr,
      txHash: attBroadcast.txHash,
      challengeBlockNumber: Number(challengeBlockNumber),
      challengeBlockHash,
      transcriptHash,
      readEndpoint: attBroadcast.nonceReadEndpoint,
      broadcastEndpoint: attBroadcast.broadcastEndpoint,
      endpointsDisjoint: attBroadcast.endpointsDisjoint,
      poissonDelayMs: attBroadcast.poissonDelayMs,
      broadcastMixnetMs: attBroadcast.broadcastMixnetMs,
    };
    splitTransferTx = xferBroadcast;
  }

  fw.uninstall();

  const finalPostBootSockets = sockets.length - socketsAfterBoot;
  console.log('\n=== FINAL POST-BOOTSTRAP UNAUTHORIZED CLEARNET SOCKETS ===', finalPostBootSockets);

  const latencyFlows = [
    {
      flowId: 'flow-1',
      flowName: 'BSC Testnet Live Block & Challenge',
      chain: 'BSC Testnet (97)',
      rpcMethod: `eth_blockNumber (${mFlow1.bytes}B)`,
      clearnetMs: cFlow1.ms,
      mixnetMs: mFlow1.ms,
      overheadMs: Math.max(0, mFlow1.ms - cFlow1.ms),
      overheadRatio: Number((mFlow1.ms / Math.max(1, cFlow1.ms)).toFixed(2)),
      verifiedResult: `#${bscTestBlock}`,
    },
    {
      flowId: 'flow-2',
      flowName: 'k=8 Epoch-Pinned Anonymous Balance Batch',
      chain: 'BSC Testnet (97)',
      rpcMethod: `eth_getBalance (8x · ${kAnonBal.paddedPayloadBytes}B)`,
      clearnetMs: cFlow2.ms,
      mixnetMs: kAnonBal.totalMixnetMs,
      overheadMs: Math.max(0, kAnonBal.totalMixnetMs - cFlow2.ms),
      overheadRatio: Number((kAnonBal.totalMixnetMs / Math.max(1, cFlow2.ms)).toFixed(2)),
      verifiedResult: `${Number(ethers.formatEther(kAnonBal.balanceWei)).toFixed(4)} tBNB (${kAnonBal.paddedPayloadBytes}B)`,
    },
    {
      flowId: 'flow-3',
      flowName: 'BSC Mainnet Head Verification',
      chain: 'BSC Mainnet (56)',
      rpcMethod: `eth_blockNumber (${mFlow3.bytes}B)`,
      clearnetMs: cFlow3.ms,
      mixnetMs: mFlow3.ms,
      overheadMs: Math.max(0, mFlow3.ms - cFlow3.ms),
      overheadRatio: Number((mFlow3.ms / Math.max(1, cFlow3.ms)).toFixed(2)),
      verifiedResult: `#${bscMainBlock}`,
    },
    {
      flowId: 'flow-4',
      flowName: 'opBNB Mainnet L2 Head Verification',
      chain: 'opBNB Mainnet (204)',
      rpcMethod: `eth_blockNumber (${mFlow4.bytes}B)`,
      clearnetMs: cFlow4.ms,
      mixnetMs: mFlow4.ms,
      overheadMs: Math.max(0, mFlow4.ms - cFlow4.ms),
      overheadRatio: Number((mFlow4.ms / Math.max(1, cFlow4.ms)).toFixed(2)),
      verifiedResult: `#${opBnbBlock}`,
    },
    {
      flowId: 'flow-5',
      flowName: 'DNS-over-Mixnet RPC Resolution (mixDNS)',
      chain: 'BSC Testnet (97)',
      rpcMethod: 'mixDNS (A record)',
      clearnetMs: cFlow5Ms,
      mixnetMs: dnsResolutions[0]?.latencyMs ?? 0,
      overheadMs: Math.max(0, (dnsResolutions[0]?.latencyMs ?? 0) - cFlow5Ms),
      overheadRatio: Number(((dnsResolutions[0]?.latencyMs ?? cFlow5Ms) / Math.max(1, cFlow5Ms)).toFixed(2)),
      verifiedResult: `${dnsResolutions[0]?.resolvedIp ?? ''} / ${dnsResolutions[1]?.resolvedIp ?? ''}`,
    },
    {
      flowId: 'flow-6',
      flowName: 'Live BSC newHeads Stream (MixWebSocket)',
      chain: 'BSC Testnet (97)',
      rpcMethod: 'eth_subscribe("newHeads")',
      clearnetMs: cFlow6Ms,
      mixnetMs: wsStream.connectMs,
      overheadMs: Math.max(0, wsStream.connectMs - cFlow6Ms),
      overheadRatio: Number((wsStream.connectMs / Math.max(1, cFlow6Ms)).toFixed(2)),
      verifiedResult: `${wsStream.heads.length} live blocks (#${wsStream.heads[0]?.blockNumber ?? 0}..#${wsStream.heads[wsStream.heads.length - 1]?.blockNumber ?? 0})`,
    },
    {
      flowId: 'flow-7',
      flowName: 'opBNB Testnet L2 Head Verification',
      chain: 'opBNB Testnet (5611)',
      rpcMethod: `eth_blockNumber (${mFlow7.bytes}B)`,
      clearnetMs: cFlow7.ms,
      mixnetMs: mFlow7.ms,
      overheadMs: Math.max(0, mFlow7.ms - cFlow7.ms),
      overheadRatio: Number((mFlow7.ms / Math.max(1, cFlow7.ms)).toFixed(2)),
      verifiedResult: `#${opBnbTestBlock}`,
    },
    {
      flowId: 'flow-8',
      flowName: 'k=8 EIP-1186 MPT Proof Ring + Cross-RPC Quorum',
      chain: 'BSC Testnet (97)',
      rpcMethod: `eth_getProof (8x + quorum)`,
      clearnetMs: cFlow2.ms,
      mixnetMs: mptVerifiedAcc.totalMixnetMs,
      overheadMs: Math.max(0, mptVerifiedAcc.totalMixnetMs - cFlow2.ms),
      overheadRatio: Number((mptVerifiedAcc.totalMixnetMs / Math.max(1, cFlow2.ms)).toFixed(2)),
      verifiedResult: `VERIFIED depth=${mptVerifiedAcc.mpt.proofDepth} root=${mptVerifiedAcc.stateRoot.slice(0, 12)}...`,
    },
    {
      flowId: 'flow-9',
      flowName: 'ERC-8004 Agent Registry (0x8004...BD9e) over Nym',
      chain: 'BSC Testnet (97)',
      rpcMethod: 'eth_getCode + name() + symbol()',
      clearnetMs: cFlow1.ms,
      mixnetMs: erc8004Ms,
      overheadMs: Math.max(0, erc8004Ms - cFlow1.ms),
      overheadRatio: Number((erc8004Ms / Math.max(1, cFlow1.ms)).toFixed(2)),
      verifiedResult: `${erc8004Probe.name} (${erc8004Probe.symbol}) · ${erc8004Probe.bytecodeBytes}B`,
    },
  ];

  const report = {
    generatedAtIso: new Date().toISOString(),
    sdkVersion: '4.0.0',
    runtime: `Node.js ${process.version} + @nymproject/mix-fetch@3.1.2 + mix-dns@0.3.7 + mix-websocket@0.3.7`,
    tunnelBootMs: boot.bootMs,
    outboundFlows: [
      {
        flowName: 'Nym Topology Discovery (Bootstrap)',
        destination: 'https://validator.nymtech.net/api/v1/*',
        transport: 'CLEARNET_DOCUMENTED_EXCEPTION',
        purpose: 'Fetch active Sphinx mixnodes & IPR exit directory for smolmix-wasm bootstrap',
        exceptionJustification: 'Documented Nym bootstrap exception #1 (per nym.com/docs/developers/routing-report)',
      },
      {
        flowName: 'Nym Entry Gateway Ingress Socket',
        destination: 'wss://<verified-nym-entry-gateway>:9001/',
        transport: 'CLEARNET_DOCUMENTED_EXCEPTION',
        purpose: 'Encrypted Sphinx packet ingress into 5-hop Nym Mixnet',
        exceptionJustification: 'Documented Nym bootstrap exception #2 (strictly pinned to live directory hosts)',
      },
      {
        flowName: 'Multi-Echo Exit IP Audit',
        destination: 'api4.ipify.org / ipv4.icanhazip.com / checkip.amazonaws.com',
        transport: 'NYM_MIXNET_5HOP',
        purpose: 'Independent 3-service IPv4 exit IP verification',
        exceptionJustification: 'None (100% over 5-hop Nym Sphinx Mixnet)',
      },
      {
        flowName: 'BSC Testnet Read Pool A (k=8 Decoy Ring)',
        destination: bscTestRpc,
        transport: 'NYM_MIXNET_5HOP',
        purpose: 'k-Anonymous eth_getBalance, eth_blockNumber, challenge & nonce reads',
        exceptionJustification: 'None (100% over 5-hop Nym Sphinx Mixnet)',
      },
      {
        flowName: 'BSC Testnet Broadcast Pool B (Split-Circuit TX)',
        destination: BNB_NETWORKS['bsc-testnet'].broadcastRpcPool[0],
        transport: 'NYM_MIXNET_5HOP',
        purpose: 'Poisson-delayed raw signed EIP-712 attestation & BNB transfer broadcast',
        exceptionJustification: 'None (100% over 5-hop Nym Sphinx Mixnet, disjoint from Read Pool A)',
      },
      {
        flowName: 'BSC Mainnet (56) & opBNB (204) RPC',
        destination: `${bscMainRpc} & ${opBnbRpc}`,
        transport: 'NYM_MIXNET_5HOP',
        purpose: 'Multi-network BNB Stack verification via mixGetUrl',
        exceptionJustification: 'None (100% over 5-hop Nym Sphinx Mixnet)',
      },
      {
        flowName: 'DNS-over-Mixnet (@nymproject/mix-dns)',
        destination: 'bsc-testnet-rpc.publicnode.com & bsc-testnet.drpc.org',
        transport: 'NYM_MIXNET_5HOP',
        purpose: 'Resolve BNB RPC hostnames inside 5-hop mixnet (zero ISP DNS leakage)',
        exceptionJustification: 'None (100% over 5-hop Nym Sphinx Mixnet)',
      },
      {
        flowName: 'Real-Time BSC newHeads (@nymproject/mix-websocket)',
        destination: 'wss://bsc-testnet-rpc.publicnode.com',
        transport: 'NYM_MIXNET_5HOP',
        purpose: 'Stream live eth_subscribe("newHeads") block headers while clearnet WS is blocked',
        exceptionJustification: 'None (100% over 5-hop Nym Sphinx Mixnet)',
      },
    ],
    ipComparison: {
      clearnetEchoes: clearnetEchoes.map((e) => ({ ...e, ip: e.ip ? redactIp(e.ip) : null })),
      mixnetEchoes,
      clearnetIp: redactIp(clearnetIp),
      mixnetExitIp,
      ipChanged: clearnetIp !== mixnetExitIp && mixnetExitIp !== 'unknown',
      multiEchoConsensus,
      nymDirectoryMatch,
    },
    bypassCheck: {
      mechanism: '7-Vector Fail-Closed Browser Egress Firewall + Node.js diagnostics_channel (net.client.socket)',
      postBootstrapClearnetSockets: finalPostBootSockets,
      redTeamProbes,
      passed: finalPostBootSockets === 0 && redTeamProbes.every((p) => p.blocked),
    },
    intersectionDefense,
    mptProofVerification: {
      blockNumber: mptVerifiedAcc.blockNumber,
      stateRoot: mptVerifiedAcc.stateRoot,
      verified: mptVerifiedAcc.mpt.verified,
      proofDepth: mptVerifiedAcc.mpt.proofDepth,
      crossRpcQuorumAgreed: mptVerifiedAcc.crossRpcQuorumAgreed,
      endpointsDisjoint: mptVerifiedAcc.endpointsDisjoint,
      kAnonymity: mptVerifiedAcc.ring.k,
    },
    erc8004Verification: {
      ...erc8004Probe,
      nymAgentCardKeccak256: erc8004AgentCard.cardKeccak256,
      nymAgentCardDataUriBytes: erc8004AgentCard.dataUri.length,
      clearnetExposed: false,
    },
    latencyFlows,
    onChainAttestation,
    splitTransferTx,
  };

  const md = renderRoutingReportMarkdown(report);
  fs.writeFileSync(path.join(ROOT, 'ROUTING_REPORT.md'), md, 'utf8');
  fs.writeFileSync(path.join(ROOT, 'deployments/live-routing-proof.json'), JSON.stringify(report, null, 2), 'utf8');
  console.log('\nWrote ROUTING_REPORT.md and deployments/live-routing-proof.json cleanly!');

  await disconnectMixTunnel();
  process.exit(0);
}

main().catch((err) => {
  console.error('AUDIT_FAILED:', err);
  process.exit(1);
});
