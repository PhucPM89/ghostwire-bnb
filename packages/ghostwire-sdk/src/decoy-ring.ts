import { getAddress, isHexString, keccak256, solidityPacked } from 'ethers';
import { CANONICAL_BSC_DECOY_POOL } from './networks.js';

export interface DecoyRingConfig {
  /** Total anonymity set size k (target + k - 1 persistent decoys). Minimum 2, default 8. */
  k: number;
  /** Secret local vault salt (stays strictly in client RAM/storage, never leaves device). */
  localSaltHex: string;
  /** Epoch identifier (e.g. '2026-W51') pinning the decoy set across repeated wallet refreshes. */
  epochId: string;
  /** Optional supplementary pool of real BSC addresses harvested from recent blocks. */
  candidatePool?: readonly string[];
}

export interface DecoyRingBatch {
  epochId: string;
  k: number;
  ringFingerprint: string;
  /** Shuffled query order for THIS refresh (set membership stays 100% invariant across refreshes!). */
  shuffledAddresses: string[];
  /** Index of target inside shuffledAddresses (strictly local to client). */
  targetIndex: number;
  /** Theoretical Shannon entropy log2(k) preserved even under infinite intersection attacks. */
  entropyBits: number;
}

export interface IntersectionAttackReport {
  refreshes: number;
  k: number;
  naiveRandomIntersectionSize: number;
  naiveCompromised: boolean;
  epochPinnedIntersectionSize: number;
  epochPinnedEntropyBits: number;
  intersectionProofPassed: boolean;
}

/**
 * Generates a cryptographically strong 32-byte local salt (never transmitted).
 */
export function generateLocalVaultSalt(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return '0x' + Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

/**
 * Computes an Epoch-Pinned Persistent k-Anonymous Decoy Ring for `targetAddress`.
 *
 * FIRST-PRINCIPLES SECURITY GUARANTEE:
 * Naive random decoys are destroyed in 2 wallet refreshes via set intersection:
 *   Batch_1 ∩ Batch_2 = {target} (0 bits entropy).
 * By deterministically pinning the (k - 1) decoys via keccak256(localSalt || epochId || target),
 * EVERY refresh emits the exact same k-element set in a fresh Fisher-Yates permutation:
 *   Batch_1 ∩ Batch_2 ∩ ... ∩ Batch_N = {target, D_1, ..., D_{k-1}} -> entropy locked at log2(k) bits!
 */
export function buildEpochPinnedDecoyRing(
  targetAddress: string,
  config: DecoyRingConfig
): DecoyRingBatch {
  // Audit Fix #5: Strictly validate 32-byte salt & unbiased Fisher-Yates shuffle
  if (!isHexString(config.localSaltHex, 32)) {
    throw new Error('localSaltHex must be a 32-byte (64-hex-char) 0x-prefixed string');
  }
  const normalizedTarget = getAddress(targetAddress.toLowerCase());
  const poolSource = config.candidatePool && config.candidatePool.length >= config.k
    ? config.candidatePool
    : CANONICAL_BSC_DECOY_POOL;

  const uniqueCandidates = Array.from(
    new Set(poolSource.map((a) => getAddress(a.toLowerCase())))
  ).filter((a) => a.toLowerCase() !== normalizedTarget.toLowerCase());

  const k = Math.max(2, Math.min(24, config.k, uniqueCandidates.length + 1));

  // Deterministic seeded score per candidate derived from keccak256(salt || epoch || target || candidate)
  const scored = uniqueCandidates.map((cand) => ({
    addr: cand,
    score: keccak256(
      solidityPacked(
        ['bytes32', 'string', 'address', 'address'],
        [config.localSaltHex, config.epochId, normalizedTarget, cand]
      )
    ),
  }));

  scored.sort((a, b) => (a.score < b.score ? -1 : a.score > b.score ? 1 : 0));
  const pinnedDecoys = scored.slice(0, k - 1).map((x) => x.addr);
  const ringSet = [normalizedTarget, ...pinnedDecoys];

  // Canonical fingerprint of the invariant k-set (sorted)
  const sortedCanonical = [...ringSet].sort((a, b) => a.toLowerCase().localeCompare(b.toLowerCase()));
  const ringFingerprint = keccak256(
    solidityPacked(['string', 'address[]'], [config.epochId, sortedCanonical])
  );

  // Unbiased rejection-sampled Fisher-Yates permutation
  const shuffled = [...ringSet];
  for (let i = shuffled.length - 1; i > 0; i--) {
    const range = i + 1;
    const limit = Math.floor(0x100000000 / range) * range;
    const buf = new Uint32Array(1);
    let r = 0;
    do {
      crypto.getRandomValues(buf);
      r = buf[0];
    } while (r >= limit);
    const j = r % range;
    const tmp = shuffled[i];
    shuffled[i] = shuffled[j];
    shuffled[j] = tmp;
  }

  return {
    epochId: config.epochId,
    k,
    ringFingerprint,
    shuffledAddresses: shuffled,
    targetIndex: shuffled.findIndex((a) => a.toLowerCase() === normalizedTarget.toLowerCase()),
    entropyBits: Number(Math.log2(k).toFixed(3)),
  };
}

/**
 * Bounded Exponential/Poisson inter-arrival delay to break RPC burst timing correlation.
 * Explicitly designed for latency-tolerant wallet/treasury/agent operations (non-MEV).
 */
export function samplePoissonJitterMs(meanMs = 450, maxMs = 1800): number {
  const buf = new Uint32Array(1);
  crypto.getRandomValues(buf);
  const u = Math.max(1e-6, (buf[0] + 1) / 4294967297);
  const expSample = -Math.log(u) * meanMs;
  return Math.min(maxMs, Math.max(80, Math.round(expSample)));
}

/**
 * Pads JSON-RPC request payloads to a fixed Constant-Envelope UTF-8 byte size (default 2048B)
 * using harmless JSON whitespace so single calls (`eth_blockNumber`) and `k=8` decoy
 * batches (`eth_getBalance`) have IDENTICAL HTTP Content-Length in UTF-8 bytes!
 */
export function padJsonRpcPayload(payload: object, envelopeSize = 2048): string {
  const raw = JSON.stringify(payload);
  const byteLen = new TextEncoder().encode(raw).length;
  if (byteLen <= envelopeSize) {
    return raw + ' '.repeat(envelopeSize - byteLen);
  }
  const rem = byteLen % envelopeSize;
  return rem === 0 ? raw : raw + ' '.repeat(envelopeSize - rem);
}

/**
 * Mathematical proof simulator comparing Naive Random Decoys vs GhostWire Epoch-Pinned Decoy Rings
 * across `refreshes` sequential RPC sessions observed by a hostile BSC RPC provider.
 */
export function simulateIntersectionAttack(
  targetAddress: string,
  k = 8,
  refreshes = 5
): IntersectionAttackReport {
  const target = getAddress(targetAddress.toLowerCase());
  const salt = generateLocalVaultSalt();
  const epochId = 'epoch-audit-2026';

  const pool = CANONICAL_BSC_DECOY_POOL.map((a) => getAddress(a.toLowerCase())).filter(
    (a) => a.toLowerCase() !== target.toLowerCase()
  );

  // 1. Naive random decoys (re-sampled every refresh)
  let naiveInter: Set<string> | null = null;
  for (let r = 0; r < refreshes; r++) {
    const copy = [...pool];
    const rnd = new Uint32Array(copy.length);
    crypto.getRandomValues(rnd);
    for (let i = copy.length - 1; i > 0; i--) {
      const j = rnd[i] % (i + 1);
      [copy[i], copy[j]] = [copy[j], copy[i]];
    }
    const batch = new Set<string>([target, ...copy.slice(0, k - 1)]);
    if (naiveInter === null) {
      naiveInter = batch;
    } else {
      const next = new Set<string>();
      for (const x of naiveInter) {
        if (batch.has(x)) next.add(x);
      }
      naiveInter = next;
    }
  }

  // 2. GhostWire Epoch-Pinned Persistent Decoy Ring
  let pinnedInter: Set<string> | null = null;
  for (let r = 0; r < refreshes; r++) {
    const ring = buildEpochPinnedDecoyRing(target, { k, localSaltHex: salt, epochId });
    const batch = new Set<string>(ring.shuffledAddresses);
    if (pinnedInter === null) {
      pinnedInter = batch;
    } else {
      const next = new Set<string>();
      for (const x of pinnedInter) {
        if (batch.has(x)) next.add(x);
      }
      pinnedInter = next;
    }
  }

  const naiveSize = naiveInter?.size ?? 1;
  const pinnedSize = pinnedInter?.size ?? 0;

  return {
    refreshes,
    k,
    naiveRandomIntersectionSize: naiveSize,
    naiveCompromised: naiveSize === 1,
    epochPinnedIntersectionSize: pinnedSize,
    epochPinnedEntropyBits: Number(Math.log2(Math.max(1, pinnedSize)).toFixed(3)),
    intersectionProofPassed: pinnedSize === k,
  };
}
