import type { IpComparisonProof } from './topology-verifier.js';
import type { RedTeamProbeResult } from './firewall.js';
import type { IntersectionAttackReport } from './decoy-ring.js';

export interface OutboundFlowEntry {
  flowName: string;
  destination: string;
  transport: 'NYM_MIXNET_5HOP' | 'CLEARNET_DOCUMENTED_EXCEPTION';
  purpose: string;
  exceptionJustification: string;
}

export interface FlowLatencyComparison {
  flowId: string;
  flowName: string;
  chain: string;
  rpcMethod: string;
  clearnetMs: number;
  mixnetMs: number;
  overheadMs: number;
  overheadRatio: number;
  verifiedResult: string;
}

export interface RoutingReportData {
  generatedAtIso: string;
  sdkVersion: string;
  runtime: string;
  outboundFlows: OutboundFlowEntry[];
  ipComparison: IpComparisonProof;
  bypassCheck: {
    mechanism: string;
    postBootstrapClearnetSockets: number;
    redTeamProbes?: RedTeamProbeResult[];
    passed: boolean;
  };
  intersectionDefense: IntersectionAttackReport;
  latencyFlows: FlowLatencyComparison[];
  onChainAttestation?: {
    chainId: number;
    registryAddress: string;
    txHash: string;
    challengeBlockNumber: number;
    challengeBlockHash: string;
    transcriptHash: string;
  };
}

export const GHOSTWIRE_EIP712_TYPES = {
  RoutingAttestation: [
    { name: 'auditor', type: 'address' },
    { name: 'expectedSubmitter', type: 'address' },
    { name: 'nonce', type: 'uint256' },
    { name: 'challengeBlockNumber', type: 'uint256' },
    { name: 'challengeBlockHash', type: 'bytes32' },
    { name: 'clearnetIpHash', type: 'bytes32' },
    { name: 'exitIpHash', type: 'bytes32' },
    { name: 'nymNodeId', type: 'uint32' },
    { name: 'flowCount', type: 'uint8' },
    { name: 'leakCount', type: 'uint8' },
    { name: 'kAnonymity', type: 'uint8' },
    { name: 'mptStateRoot', type: 'bytes32' },
    { name: 'crossRpcQuorum', type: 'uint8' },
    { name: 'multiChainCount', type: 'uint8' },
    { name: 'mptProofVerified', type: 'bool' },
    { name: 'transcriptHash', type: 'bytes32' },
  ],
};

function escMdCell(v: string): string {
  return String(v ?? '')
    .replace(/[\r\n]+/g, ' ')
    .replace(/\|/g, '\\|')
    .replace(/`/g, "'");
}

export function redactClearnetIp(ip: string): string {
  const parts = String(ip ?? '').trim().split('.');
  if (parts.length === 4) {
    return `${parts[0]}.${parts[1]}.x.x (redacted)`;
  }
  return 'redacted';
}

export function renderRoutingReportMarkdown(report: RoutingReportData): string {
  const flowRows = report.outboundFlows
    .map(
      (f) =>
        `| ${escMdCell(f.flowName)} | \`${escMdCell(f.destination)}\` | **${escMdCell(f.transport)}** | ${escMdCell(f.purpose)} | ${escMdCell(f.exceptionJustification)} |`
    )
    .join('\n');

  const latencyRows = report.latencyFlows
    .map(
      (l) =>
        `| ${escMdCell(l.flowName)} | ${escMdCell(l.chain)} | \`${escMdCell(l.rpcMethod)}\` | ${l.clearnetMs} ms | ${l.mixnetMs} ms | +${l.overheadMs} ms (${l.overheadRatio.toFixed(1)}x) | \`${escMdCell(l.verifiedResult)}\` |`
    )
    .join('\n');

  const node = report.ipComparison.nymDirectoryMatch;
  const safeClearnet = redactClearnetIp(report.ipComparison.clearnetIp);

  return `# GhostWire — Nym Mixnet Routing Report (BNB Chain Privacy Hackathon)

- **Generated:** ${report.generatedAtIso}
- **SDK:** \`@ghostwire/bnb-nym-sdk\` v${report.sdkVersion} (\`@nymproject/mix-fetch@3.1.2\`)
- **Runtime:** ${report.runtime}

---

## 1. Outbound Network-Flow Coverage & Documented Clearnet Exceptions

| Flow | Destination | Transport | Purpose | Clearnet Exception Justification |
|---|---|---|---|---|
${flowRows}

---

## 2. Source-IP Comparison & Live Nym Validator Directory Proof

| Metric | Clearnet Baseline | Over Nym 5-Hop Sphinx Mixnet |
|---|---|---|
| **Observed Source IP** | \`${safeClearnet}\` | \`${escMdCell(report.ipComparison.mixnetExitIp)}\` |
| **IP Changed?** | — | **${report.ipComparison.ipChanged ? 'YES (VERIFIED)' : 'NO'}** |
| **Multi-Echo Consensus** | ${report.ipComparison.clearnetEchoes.filter((e) => e.ok).length}/${report.ipComparison.clearnetEchoes.length} public echoes | ${report.ipComparison.mixnetEchoes.filter((e) => e.ok).length}/${report.ipComparison.mixnetEchoes.length} public echoes |
| **Live \`validator.nymtech.net\` Match** | Not a Nym exit node | **${node.matched ? `VERIFIED — Node #${node.nodeId} (${node.hostname ? `${node.hostname}, ` : ''}${node.location || 'Global'})` : 'NOT MATCHED'}** |
| **Nym Exit Ed25519 Key** | — | \`${node.ed25519Key || 'n/a'}\` |
| **Nym Exit IPR Address** | — | \`${node.exitIprAddress || 'n/a'}\` |

---

## 3. Accidental Routing Bypass Prevention & Leak Verification

- **Enforcement Mechanism:** ${report.bypassCheck.mechanism}
- **Post-Bootstrap Unauthorized Clearnet Sockets:** **\`${report.bypassCheck.postBootstrapClearnetSockets}\`**
- **Fail-Closed Bypass Verdict:** **${report.bypassCheck.passed ? 'PASS (0 LEAKS)' : 'FAIL'}**
- **RPC Intersection-Attack Defense (Epoch-Pinned k-Anon Ring, k=${report.intersectionDefense.k} across ${report.intersectionDefense.refreshes} refreshes):**
  - Naive random decoys intersection size: **${report.intersectionDefense.naiveRandomIntersectionSize}** (${report.intersectionDefense.naiveCompromised ? 'COMPROMISED -> 0 bits entropy' : 'ok'})
  - GhostWire Epoch-Pinned Ring intersection size: **${report.intersectionDefense.epochPinnedIntersectionSize}** (**${report.intersectionDefense.epochPinnedEntropyBits} bits entropy preserved**)

---

## 4. Real BNB Chain Flow Latency Comparison (Clearnet vs Nym 5-Hop Sphinx Mixnet)

| Flow | Network | RPC Method | Clearnet Latency | Nym Mixnet Latency | Overhead | Verified Live Result |
|---|---|---|---:|---:|---:|---|
${latencyRows}

${
  report.onChainAttestation
    ? `---

## 5. On-Chain BSC Testnet Cryptographic Routing Attestation

- **Registry Contract (BSC Testnet 97):** \`${report.onChainAttestation.registryAddress}\`
- **Challenge Anchor:** Block \`#${report.onChainAttestation.challengeBlockNumber}\` (\`${report.onChainAttestation.challengeBlockHash}\`)
- **Attestation TX Hash (Broadcast over Nym Mixnet):** \`${report.onChainAttestation.txHash}\`
- **Canonical Transcript Hash:** \`${report.onChainAttestation.transcriptHash}\`
`
    : ''
}`;
}
