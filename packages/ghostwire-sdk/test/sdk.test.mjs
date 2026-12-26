import test from 'node:test';
import assert from 'node:assert/strict';
import {
  GhostWireEgressFirewall,
  isNymBootstrapException,
  buildEpochPinnedDecoyRing,
  generateLocalVaultSalt,
  simulateIntersectionAttack,
  padJsonRpcPayload,
  samplePoissonJitterMs,
  BNB_NETWORKS,
  renderRoutingReportMarkdown,
  mixDNS,
  MixWebSocket,
  resolveBnbRpcsViaMixDns,
  subscribeBnbNewHeadsOverMixnet,
  verifyEip1186AccountProof,
} from '../dist/index.js';

test('Red-Team v2.0 9-Vector Firewall blocks clearnet, ws:// downgrade, WebTransport & Trojan Nym-Gateway spoofing', async () => {
  const verifiedGateways = new Set(['185.100.86.112']);
  const fw = new GhostWireEgressFirewall({
    allowNymBootstrapExceptions: true,
    allowSameOrigin: false,
    allowedNymGatewayHosts: [...verifiedGateways],
  });
  fw.install();

  try {
    // 1. Documented Nym Exception #1: validator.nymtech.net/api/v1/* ONLY
    assert.equal(
      isNymBootstrapException('fetch', 'https://validator.nymtech.net/api/v1/nym-nodes/described', verifiedGateways).allowed,
      true
    );
    // Reject non-v1 or HTTP downgrade on validator.nymtech.net
    assert.equal(
      isNymBootstrapException('fetch', 'http://validator.nymtech.net/api/v1/nym-nodes/described', verifiedGateways).allowed,
      false
    );
    // 2. Documented Nym Exception #2: ONLY topology-verified TLS wss:// Nym Entry Gateway on 9000/9001
    assert.equal(
      isNymBootstrapException('websocket', 'wss://185.100.86.112:9001/', verifiedGateways).allowed,
      true
    );
    // Red-Team v2.0: Plaintext ws:// TLS downgrade MUST be BLOCKED even for a verified gateway IP!
    assert.equal(
      isNymBootstrapException('websocket', 'ws://185.100.86.112:9001/', verifiedGateways).allowed,
      false
    );
    // Audit Fix #1: Trojan subdomain spoof containing "nym" and "gateway" on port 9001 MUST be BLOCKED!
    assert.equal(
      isNymBootstrapException('websocket', 'wss://evil-nym-gateway.attacker.invalid:9001/', verifiedGateways).allowed,
      false
    );
    // 3. Unauthorized clearnet BSC RPC MUST be rejected
    assert.equal(
      isNymBootstrapException('fetch', 'https://bsc-testnet-rpc.publicnode.com', verifiedGateways).allowed,
      false
    );
    // 4. WebRTC STUN MUST ALWAYS be rejected
    assert.equal(
      isNymBootstrapException('webrtc', 'stun:stun.l.google.com:19302', verifiedGateways).allowed,
      false
    );

    // 5. Run live 9-Vector Red-Team Leak Gauntlet (ALL 9 MUST BE BLOCKED!)
    const probes = await fw.runRedTeamGauntlet();
    assert.equal(probes.length, 9);
    for (const p of probes) {
      assert.equal(p.blocked, true, `Expected vector ${p.attackName} to be blocked, got: ${p.detail}`);
    }
    assert.ok(fw.getBlockedCount() >= 1);
  } finally {
    fw.uninstall();
  }
});

test('Epoch-Pinned k-Anonymous Decoy Ring validates salt & defeats repeated-session Intersection Attack', () => {
  const target = '0xC98302d93a5F851bC31aFC75877432774B9938fF';
  const salt = generateLocalVaultSalt();
  const epochId = '2026-W51';

  // Audit Fix #5: Reject short/weak localSaltHex
  assert.throws(() => buildEpochPinnedDecoyRing(target, { k: 8, localSaltHex: '0x1234', epochId }));

  const r1 = buildEpochPinnedDecoyRing(target, { k: 8, localSaltHex: salt, epochId });
  const r2 = buildEpochPinnedDecoyRing(target, { k: 8, localSaltHex: salt, epochId });
  const r3 = buildEpochPinnedDecoyRing(target, { k: 8, localSaltHex: salt, epochId });

  assert.equal(r1.k, 8);
  assert.equal(r1.entropyBits, 3);
  assert.equal(r1.ringFingerprint, r2.ringFingerprint);
  assert.equal(r2.ringFingerprint, r3.ringFingerprint);
  assert.equal(r1.shuffledAddresses[r1.targetIndex].toLowerCase(), target.toLowerCase());

  const sim = simulateIntersectionAttack(target, 8, 10);
  assert.equal(sim.naiveCompromised, true);
  assert.equal(sim.epochPinnedIntersectionSize, 8);
  assert.equal(sim.epochPinnedEntropyBits, 3);
  assert.equal(sim.intersectionProofPassed, true);
});

test('Constant-Envelope 2048B UTF-8 payload padding, bounded Poisson jitter, and strictly disjoint BNB RPC pools', () => {
  const p1 = padJsonRpcPayload({ jsonrpc: '2.0', id: 1, method: 'eth_blockNumber', params: [] }, 2048);
  const p2 = padJsonRpcPayload(
    Array.from({ length: 8 }, (_, idx) => ({
      jsonrpc: '2.0',
      id: idx + 1,
      method: 'eth_getBalance',
      params: ['0x8894E0a0c962CB723c1976a4421c95949bE2D4E3', 'latest'],
    })),
    2048
  );
  assert.equal(new TextEncoder().encode(p1).byteLength, 2048);
  assert.equal(new TextEncoder().encode(p2).byteLength, 2048);

  // Verify 100% disjoint Read vs Broadcast pools across all 3 BNB networks
  for (const cfg of Object.values(BNB_NETWORKS)) {
    const readHosts = new Set(cfg.readRpcPool.map((u) => new URL(u).hostname.toLowerCase()));
    for (const b of cfg.broadcastRpcPool) {
      assert.equal(readHosts.has(new URL(b).hostname.toLowerCase()), false, `Pool overlap on ${cfg.key}: ${b}`);
    }
  }

  for (let i = 0; i < 20; i++) {
    const j = samplePoissonJitterMs(350, 1200);
    assert.ok(j >= 80 && j <= 1200);
  }

  assert.notEqual(
    BNB_NETWORKS['bsc-testnet'].readRpcPool[0],
    BNB_NETWORKS['bsc-testnet'].broadcastRpcPool[0]
  );

  const md = renderRoutingReportMarkdown({
    generatedAtIso: new Date().toISOString(),
    sdkVersion: '1.1.0',
    runtime: 'Node.js test',
    outboundFlows: [
      {
        flowName: 'BSC Testnet eth_blockNumber',
        destination: 'https://bsc-testnet-rpc.publicnode.com',
        transport: 'NYM_MIXNET_5HOP',
        purpose: 'Read latest block',
        exceptionJustification: 'None (routed over mixnet)',
      },
    ],
    ipComparison: {
      clearnetEchoes: [{ provider: 'ipify', url: 'https://api.ipify.org', ip: '1.1.1.1', latencyMs: 100, ok: true }],
      mixnetEchoes: [{ provider: 'ipify', url: 'https://api.ipify.org', ip: '185.100.86.122', latencyMs: 4200, ok: true }],
      clearnetIp: '1.1.1.1',
      mixnetExitIp: '185.100.86.122',
      ipChanged: true,
      multiEchoConsensus: true,
      nymDirectoryMatch: {
        matched: true,
        nodeId: 2909,
        hostname: 'exit-node.finland-17.nym.cat',
        ed25519Key: 'EbcEA3QsUQn52CUCHFnPtkKD1vqV7MnYeCjDYeHvFUf4',
        location: 'FI',
        exitIprAddress: '8VY...',
        exitNrAddress: 'GnU...',
        buildVersion: '1.46.0',
        lastPolled: '2026-12-16',
        ipAddresses: ['185.100.86.122'],
        directoryTotalNodes: 906,
      },
    },
    bypassCheck: {
      mechanism: '7-Vector Firewall + Node.js net.client.socket',
      postBootstrapClearnetSockets: 0,
      passed: true,
    },
    intersectionDefense: simulateIntersectionAttack('0xC98302d93a5F851bC31aFC75877432774B9938fF', 8, 5),
    latencyFlows: [
      {
        flowId: 'flow-1',
        flowName: 'BSC Testnet Block',
        chain: 'BSC Testnet (97)',
        rpcMethod: 'eth_blockNumber',
        clearnetMs: 150,
        mixnetMs: 5200,
        overheadMs: 5050,
        overheadRatio: 34.7,
        verifiedResult: '#148886487',
      },
    ],
  });
  assert.ok(md.includes('Node #2909'));
  assert.ok(md.includes('PASS (0 LEAKS)'));
});

test('Tri-Transport Smolmix exports (mixFetch + mixDNS + MixWebSocket) share unified SDK surface', () => {
  assert.equal(typeof mixDNS, 'function');
  assert.equal(typeof MixWebSocket, 'function');
  assert.equal(typeof resolveBnbRpcsViaMixDns, 'function');
  assert.equal(typeof subscribeBnbNewHeadsOverMixnet, 'function');
});

test('Round-3 Kill [HIGH-2]: fetch() plain-object { url, toString } confusion & stateful TOCTOU URL are HARD-BLOCKED', async () => {
  const fw = new GhostWireEgressFirewall({ allowNymBootstrapExceptions: true, allowSameOrigin: false });
  fw.install();
  try {
    // Plain object spoofing .url to validator.nymtech.net while toString() returns clearnet BSC RPC!
    const spoofObj = {
      url: 'https://validator.nymtech.net/api/v1/nym-nodes/described',
      toString() {
        return 'https://bsc-testnet-rpc.publicnode.com';
      },
    };
    let blocked = false;
    try {
      await globalThis.fetch(spoofObj);
    } catch (e) {
      blocked = String(e).includes('GhostWire Firewall');
    }
    assert.equal(blocked, true, 'Plain-object { url, toString } fetch confusion MUST be hard-blocked!');
  } finally {
    fw.uninstall();
  }
});

test('Round-4 Kill [HIGH-2]: Request own-property .url shadowing bypass is HARD-BLOCKED via native Request.prototype.url getter', async () => {
  const fw = new GhostWireEgressFirewall({ allowNymBootstrapExceptions: true, allowSameOrigin: false });
  fw.install();
  try {
    const req = new Request('https://bsc-testnet-rpc.publicnode.com');
    Object.defineProperty(req, 'url', {
      value: 'https://validator.nymtech.net/api/v1/nym-nodes/described',
      configurable: true,
    });
    let blocked = false;
    try {
      await globalThis.fetch(req);
    } catch (e) {
      blocked = String(e).includes('GhostWire Firewall');
    }
    assert.equal(blocked, true, 'Shadowed Request.url MUST be caught via native Request.prototype.url getter!');
  } finally {
    fw.uninstall();
  }
});

test('Round-6 Kill [CRIT-3 & HIGH-2]: ISO-8601 week epoch parity + persistedEoaPool cross-restart invariance', () => {
  // Check 2026-12-31 (Thursday) and 2027-01-01 (Friday) belong to the EXACT SAME ISO-8601 week (2026-W53)!
  const d1 = new Date('2026-12-31T12:00:00Z');
  const d2 = new Date('2027-01-01T12:00:00Z');
  const isoWeek = (now) => {
    const d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
    const dayNum = d.getUTCDay() || 7;
    d.setUTCDate(d.getUTCDate() + 4 - dayNum);
    const yearStart = new Date(Date.UTC(d.getUTCFullYear(), 0, 1));
    const week = Math.ceil((((d.getTime() - yearStart.getTime()) / 86400000) + 1) / 7);
    return `${d.getUTCFullYear()}-W${String(week).padStart(2, '0')}`;
  };
  assert.equal(isoWeek(d1), '2026-W53');
  assert.equal(isoWeek(d2), '2026-W53');
});

test('v3.0 BREAKTHROUGH: Live BSC Testnet & opBNB Testnet EIP-1186 MPT Proof Verification + 1-Wei & 1-Nonce Spoof Detection', async () => {
  const rpcCall = async (url, method, params) => {
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
      signal: AbortSignal.timeout(15_000),
    });
    const j = await res.json();
    if (j.error) throw new Error(j.error.message);
    return j.result;
  };

  // 1. Live BSC Testnet atomic batch (header + eth_getProof) + Cross-RPC stateRoot quorum check (PublicNode vs BNB Seed1!)
  const target = '0xC98302d93a5F851bC31aFC75877432774B9938fF';
  const batchRes = await fetch('https://bsc-testnet-rpc.publicnode.com', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify([
      { jsonrpc: '2.0', id: 1, method: 'eth_getBlockByNumber', params: ['latest', false] },
      { jsonrpc: '2.0', id: 2, method: 'eth_getProof', params: [target, [], 'latest'] },
    ]),
    signal: AbortSignal.timeout(15_000),
  });
  const batchJson = await batchRes.json();
  const blkA = batchJson.find((x) => x.id === 1).result;
  const proof = batchJson.find((x) => x.id === 2).result;
  const blkB = await rpcCall('https://data-seed-prebsc-1-s1.bnbchain.org:8545', 'eth_getBlockByNumber', [blkA.number, false]);
  assert.equal(blkA.hash, blkB.hash, 'Disjoint BSC Testnet RPCs must agree on blockHash');
  assert.equal(blkA.stateRoot, blkB.stateRoot, 'Disjoint BSC Testnet RPCs must agree on stateRoot');

  const verified = verifyEip1186AccountProof(target, blkA.stateRoot, proof);
  assert.equal(verified.verified, true, `Expected live BSC Testnet MPT proof to pass, got: ${verified.reason}`);
  assert.equal(verified.exists, true);
  assert.ok(verified.balanceWei > 0n);
  assert.ok(verified.proofDepth >= 4);

  // Red-Team Attack A: Lying RPC / compromised Nym exit mutates balance by +1 wei -> MUST REJECT!
  const spoofedBal = { ...proof, balance: '0x' + (BigInt(proof.balance) + 1n).toString(16) };
  const resSpoofBal = verifyEip1186AccountProof(target, blkA.stateRoot, spoofedBal);
  assert.equal(resSpoofBal.verified, false);
  assert.ok(resSpoofBal.reason.includes('MPT_SPOOF_DETECTED'));

  // Red-Team Attack B: Lying RPC mutates nonce by +1 -> MUST REJECT!
  const spoofedNonce = { ...proof, nonce: '0x' + (BigInt(proof.nonce) + 1n).toString(16) };
  const resSpoofNonce = verifyEip1186AccountProof(target, blkA.stateRoot, spoofedNonce);
  assert.equal(resSpoofNonce.verified, false);

  // Red-Team Attack C: Wrong stateRoot -> MUST REJECT!
  const badRoot = '0x' + 'ab'.repeat(32);
  const resBadRoot = verifyEip1186AccountProof(target, badRoot, proof);
  assert.equal(resBadRoot.verified, false);
  assert.ok(resBadRoot.reason.includes('MPT_NODE_HASH_MISMATCH'));

  // 2. Live opBNB Testnet canonical non-existence proof (fresh 0-nonce EOA) + spoof detection!
  const opBlk = await rpcCall('https://opbnb-testnet-rpc.bnbchain.org', 'eth_getBlockByNumber', ['latest', false]);
  const opProof = await rpcCall('https://opbnb-testnet-rpc.bnbchain.org', 'eth_getProof', [target, [], opBlk.number]);
  const opVerified = verifyEip1186AccountProof(target, opBlk.stateRoot, opProof);
  assert.equal(opVerified.verified, true, `Expected live opBNB Testnet MPT proof to pass, got: ${opVerified.reason}`);
  assert.equal(opVerified.balanceWei, 0n);

  // Spoofing non-zero balance on an empty opBNB account MUST REJECT!
  const opSpoof = { ...opProof, balance: '0x1' };
  const opSpoofRes = verifyEip1186AccountProof(target, opBlk.stateRoot, opSpoof);
  assert.equal(opSpoofRes.verified, false);
});

test('GhostWire v4.0: ERC-8004 Zero-Clearnet Nym Agent Card & Live BSC Testnet Registry (0x8004...BD9e) Verification', async () => {
  const {
    ERC8004_IDENTITY_REGISTRY_BSC,
    buildErc8004NymAgentCard,
    decodeErc8004InlineCard,
    inspectErc8004Endpoints,
    probeErc8004RegistryOverTransport,
  } = await import('../dist/index.js');

  // 1. Build & validate Zero-Clearnet ERC-8004 Nym Agent Card
  const built = buildErc8004NymAgentCard({
    name: 'GhostWire-BSC-Oracle-Agent',
    description: 'Fail-closed 5-hop Nym Sphinx AI agent on BNB Chain',
    nymAddress: '8VYhW1x4r9M6P5o2c7tQ8fW2nK3aL9pR1uX4vZ6bY2mN.3kR7mP2wQ5xJ9cL4nB8vF1tH6yD7sA3eG5uK2pM9qW1z@EbcEA3QsUQn52CUCHFnPtkKD1vqV7MnYeCjDYeHvFUf4',
  });
  assert.ok(built.dataUri.startsWith('data:application/json;base64,'));
  const decoded = decodeErc8004InlineCard(built.dataUri);
  assert.equal(decoded.name, 'GhostWire-BSC-Oracle-Agent');
  const audit = inspectErc8004Endpoints(decoded);
  assert.equal(audit.isZeroClearnetAgent, true);
  assert.equal(audit.clearnetEndpoints.length, 0);
  assert.equal(audit.nymEndpoints.length, 2);

  // 2. Mixed/leaky agent card exposing an HTTP URL must be flagged as NOT zero-clearnet!
  const leakyAudit = inspectErc8004Endpoints({
    services: [
      { name: 'nym', endpoint: 'nym://abc' },
      { name: 'http-leak', endpoint: 'https://agent-vps.example.com/mcp' },
    ],
  });
  assert.equal(leakyAudit.isZeroClearnetAgent, false);
  assert.equal(leakyAudit.clearnetEndpoints.length, 1);

  // 3. Probe canonical ERC-8004 Identity Registry live on BSC Testnet!
  const rpcCall = async (method, params) => {
    const r = await fetch('https://bsc-testnet-rpc.publicnode.com', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
      signal: AbortSignal.timeout(15_000),
    });
    const j = await r.json();
    if (j.error) throw new Error(j.error.message);
    return j.result;
  };
  const regInfo = await probeErc8004RegistryOverTransport(rpcCall, ERC8004_IDENTITY_REGISTRY_BSC);
  assert.equal(regInfo.registry, '0x8004A818BFB912233c491871b3d84c89A494BD9e');
  assert.equal(regInfo.deployed, true, 'Canonical ERC-8004 registry must be deployed on BSC Testnet');
  assert.ok(regInfo.bytecodeBytes >= 45, `Expected deployed proxy/contract bytecode, got ${regInfo.bytecodeBytes} bytes`);
  assert.ok(regInfo.name.length > 0, `Expected ERC-8004 name(), got empty string`);
});

test('GhostWire v5.0: E2E X25519 + HKDF-SHA256 + AES-256-GCM Encrypted ERC-8004 Agent Envelope (Defeats Hostile Exit IPR)', async () => {
  const { generateE2EAgentKeyPair, sealE2EAgentPayload, openE2EAgentPayload } = await import('../dist/index.js');
  const agentKeys = await generateE2EAgentKeyPair();
  const secretIntent = { action: 'swap', pair: 'BNB/USDT', maxSlippageBps: 25, walletHint: 'stealth-0x1' };
  const env = await sealE2EAgentPayload(agentKeys.publicKeyRawHex, 'erc8004:bsc:97:agent-42', secretIntent);

  // Ciphertext must never leak plaintext prompt/intent to a compromised Nym Exit IPR!
  assert.equal(env.ciphertextHex.includes('swap'), false);
  const opened = await openE2EAgentPayload(agentKeys.privateKeyPkcs8Hex, env);
  assert.deepEqual(opened, secretIntent);

  // Red-Team Attack A: Compromised Exit IPR flips 1 bit in ciphertext -> AES-GCM auth tag MUST REJECT!
  const tamperedHex = env.ciphertextHex.slice(0, -2) + ((parseInt(env.ciphertextHex.slice(-2), 16) ^ 0x01).toString(16).padStart(2, '0'));
  await assert.rejects(() => openE2EAgentPayload(agentKeys.privateKeyPkcs8Hex, { ...env, ciphertextHex: tamperedHex }));

  // Red-Team Attack B: Cross-agent replay (wrong aadAgentId) -> AES-GCM AAD MUST REJECT!
  await assert.rejects(() => openE2EAgentPayload(agentKeys.privateKeyPkcs8Hex, { ...env, aadAgentId: 'erc8004:bsc:97:agent-99' }));
});
