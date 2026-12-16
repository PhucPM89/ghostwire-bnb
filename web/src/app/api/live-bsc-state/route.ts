import { NextResponse } from 'next/server';
import { ethers } from 'ethers';

export const dynamic = 'force-dynamic';

const GHOSTWIRE_REGISTRY_ADDRESS = '0xF1EDf8400391f5D3B6164d020F33BF02e4350f41';

const REGISTRY_ABI = [
  'function attestationCount() external view returns (uint256)',
  'function splitTransferCount() external view returns (uint256)',
  'function getLiveChallenge() external view returns (uint256 challengeBlockNumber, bytes32 challengeBlockHash)',
  'function getRecentAttestations(uint256 maxCount) external view returns (tuple(uint256 id,address auditor,address submitter,uint256 nonce,uint256 challengeBlockNumber,bytes32 challengeBlockHash,bytes32 clearnetIpHash,bytes32 exitIpHash,uint32 nymNodeId,uint8 flowCount,uint8 kAnonymity,bytes32 transcriptHash,uint64 recordedAt)[])',
];

const RPCS = [
  'https://bsc-testnet-rpc.publicnode.com',
  'https://bsc-testnet.drpc.org',
];

export async function GET() {
  let lastErr: unknown;
  for (const rpc of RPCS) {
    try {
      const provider = new ethers.JsonRpcProvider(rpc, 97, { staticNetwork: true });
      const registry = new ethers.Contract(GHOSTWIRE_REGISTRY_ADDRESS, REGISTRY_ABI, provider);
      const [blockNumber, attCount, splitCount, challenge, recentRaw] = await Promise.all([
        provider.getBlockNumber(),
        registry.attestationCount(),
        registry.splitTransferCount(),
        registry.getLiveChallenge(),
        registry.getRecentAttestations(10),
      ]);

      const recentAttestations = (recentRaw as Array<Record<string, unknown>>).map((r) => ({
        id: Number(r.id),
        auditor: String(r.auditor),
        submitter: String(r.submitter),
        nonce: Number(r.nonce),
        challengeBlockNumber: Number(r.challengeBlockNumber),
        challengeBlockHash: String(r.challengeBlockHash),
        clearnetIpHash: String(r.clearnetIpHash),
        exitIpHash: String(r.exitIpHash),
        nymNodeId: Number(r.nymNodeId),
        flowCount: Number(r.flowCount),
        kAnonymity: Number(r.kAnonymity),
        transcriptHash: String(r.transcriptHash),
        recordedAt: Number(r.recordedAt),
      }));

      return NextResponse.json({
        ok: true,
        chainId: 97,
        rpcUsed: rpc,
        registryAddress: GHOSTWIRE_REGISTRY_ADDRESS,
        latestBlock: blockNumber,
        attestationCount: Number(attCount),
        splitTransferCount: Number(splitCount),
        liveChallenge: {
          blockNumber: Number(challenge.challengeBlockNumber),
          blockHash: String(challenge.challengeBlockHash),
        },
        recentAttestations,
      });
    } catch (err) {
      lastErr = err;
    }
  }

  return NextResponse.json(
    { ok: false, error: String(lastErr) },
    { status: 502 }
  );
}
