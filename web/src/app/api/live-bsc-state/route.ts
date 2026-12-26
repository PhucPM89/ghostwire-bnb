import { NextResponse } from 'next/server';
import { ethers } from 'ethers';

export const dynamic = 'force-dynamic';

const GHOSTWIRE_REGISTRY_ADDRESS = '0xA2d16ADa57F94AFB2B0d357c70d08c9b25dc8DC9';
const PRIMARY_AUDITOR = '0xC98302d93a5F851bC31aFC75877432774B9938fF';

const REGISTRY_ABI = [
  'function attestationCount() external view returns (uint256)',
  'function splitTransferCount() external view returns (uint256)',
  'function getLiveChallenge() external view returns (uint256 challengeBlockNumber, bytes32 challengeBlockHash)',
  'function getRecentAttestations(uint256 maxCount) external view returns (tuple(uint256 id,address auditor,address submitter,uint256 nonce,uint256 challengeBlockNumber,bytes32 challengeBlockHash,bytes32 clearnetIpHash,bytes32 exitIpHash,uint32 nymNodeId,uint8 flowCount,uint8 kAnonymity,bytes32 mptStateRoot,uint8 crossRpcQuorum,uint8 multiChainCount,bool mptProofVerified,bytes32 transcriptHash,uint64 recordedAt)[])',
  'function getAttestationsByAuditor(address auditor, uint256 maxCount) external view returns (tuple(uint256 id,address auditor,address submitter,uint256 nonce,uint256 challengeBlockNumber,bytes32 challengeBlockHash,bytes32 clearnetIpHash,bytes32 exitIpHash,uint32 nymNodeId,uint8 flowCount,uint8 kAnonymity,bytes32 mptStateRoot,uint8 crossRpcQuorum,uint8 multiChainCount,bool mptProofVerified,bytes32 transcriptHash,uint64 recordedAt)[])',
];

const RPCS = [
  'https://bsc-testnet-rpc.publicnode.com',
  'https://bsc-testnet.drpc.org',
];

let cachedPayload: { ts: number; data: Record<string, unknown> } | null = null;
const CACHE_TTL_MS = 15_000;

export async function GET() {
  if (cachedPayload && Date.now() - cachedPayload.ts < CACHE_TTL_MS) {
    return NextResponse.json(cachedPayload.data, {
      headers: { 'Cache-Control': 'public, s-maxage=15, stale-while-revalidate=30' },
    });
  }
  let lastErr: unknown;
  for (const rpc of RPCS) {
    try {
      const fetchReq = new ethers.FetchRequest(rpc);
      fetchReq.timeout = 10_000;
      const provider = new ethers.JsonRpcProvider(fetchReq, 97, { staticNetwork: true });
      const registry = new ethers.Contract(GHOSTWIRE_REGISTRY_ADDRESS, REGISTRY_ABI, provider);
      const [blockNumber, attCount, splitCount, challenge, recentRaw, auditorRaw] = await Promise.all([
        provider.getBlockNumber(),
        registry.attestationCount(),
        registry.splitTransferCount(),
        registry.getLiveChallenge(),
        registry.getRecentAttestations(10),
        registry.getAttestationsByAuditor(PRIMARY_AUDITOR, 5),
      ]);

      const mapRow = (r: Record<string, unknown>) => ({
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
        mptStateRoot: String(r.mptStateRoot),
        crossRpcQuorum: Number(r.crossRpcQuorum),
        multiChainCount: Number(r.multiChainCount),
        mptProofVerified: Boolean(r.mptProofVerified),
        transcriptHash: String(r.transcriptHash),
        recordedAt: Number(r.recordedAt),
      });

      const recentAttestations = (recentRaw as Array<Record<string, unknown>>).map(mapRow);
      const auditorAttestations = (auditorRaw as Array<Record<string, unknown>>).map(mapRow);

      const data = {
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
        auditorAttestations,
      };
      cachedPayload = { ts: Date.now(), data };
      return NextResponse.json(data, {
        headers: { 'Cache-Control': 'public, s-maxage=15, stale-while-revalidate=30' },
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
