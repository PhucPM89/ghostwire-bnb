import { decodeRlp, encodeRlp, getBytes, hexlify, keccak256, toBeHex, zeroPadValue } from 'ethers';

export interface Eip1186AccountProofResponse {
  address: string;
  balance: string;
  codeHash: string;
  nonce: string;
  storageHash: string;
  accountProof: string[];
}

export interface VerifiedMptAccount {
  verified: boolean;
  exists: boolean;
  address: string;
  stateRoot: string;
  nonce: bigint;
  balanceWei: bigint;
  storageHash: string;
  codeHash: string;
  proofDepth: number;
  reason?: string;
}

const EMPTY_CODE_HASH = '0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470';
const EMPTY_STORAGE_ROOT = '0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421';

function bytesToNibbles(bytes: Uint8Array): number[] {
  const out: number[] = [];
  for (let i = 0; i < bytes.length; i++) {
    out.push((bytes[i] >> 4) & 0x0f);
    out.push(bytes[i] & 0x0f);
  }
  return out;
}

function decodeCompactPath(compactBytes: Uint8Array): { isLeaf: boolean; nibbles: number[] } {
  if (compactBytes.length === 0) {
    throw new Error('Empty compact path in MPT node');
  }
  const nibbles = bytesToNibbles(compactBytes);
  const flag = nibbles[0];
  const isLeaf = flag === 2 || flag === 3;
  const isOdd = flag === 1 || flag === 3;
  if (flag > 3) {
    throw new Error(`Invalid MPT compact prefix nibble: ${flag}`);
  }
  if (!isOdd && nibbles[1] !== 0) {
    throw new Error(`Non-canonical even HP padding nibble: ${nibbles[1]}`);
  }
  return {
    isLeaf,
    nibbles: isOdd ? nibbles.slice(1) : nibbles.slice(2),
  };
}

function rlpBytesToBigInt(hexOrBytes: string): bigint {
  if (!hexOrBytes || hexOrBytes === '0x') return 0n;
  return BigInt(hexOrBytes);
}

function normalizeHash32(h: string): string {
  return zeroPadValue(h, 32).toLowerCase();
}

function decodeRlpAccountTuple(rlpHex: string): {
  nonce: bigint;
  balanceWei: bigint;
  storageHash: string;
  codeHash: string;
} {
  const decoded = decodeRlp(rlpHex);
  if (!Array.isArray(decoded) || decoded.length !== 4) {
    throw new Error('Invalid RLP account tuple (expected 4 items)');
  }
  const [nonceRlp, balRlp, storageRlp, codeRlp] = decoded as string[];
  return {
    nonce: rlpBytesToBigInt(nonceRlp),
    balanceWei: rlpBytesToBigInt(balRlp),
    storageHash: normalizeHash32(storageRlp),
    codeHash: normalizeHash32(codeRlp),
  };
}

/**
 * Pure-TypeScript Cryptographic Ethereum/BSC/opBNB Yellow-Paper Appendix D
 * Keccak-256 RLP Merkle-Patricia Trie (EIP-1186) Account Proof Verifier.
 *
 * Defeats rogue RPC nodes and compromised Nym exit gateways attempting to spoof
 * account balances, nonces, or codeHashes: even a 1-wei mutation fails verification!
 */
export function verifyEip1186AccountProof(
  address: string,
  expectedStateRoot: string,
  proof: Eip1186AccountProofResponse
): VerifiedMptAccount {
  const normRoot = normalizeHash32(expectedStateRoot);
  const normAddr = address.toLowerCase();
  const baseFail = (reason: string): VerifiedMptAccount => ({
    verified: false,
    exists: false,
    address: normAddr,
    stateRoot: normRoot,
    nonce: 0n,
    balanceWei: 0n,
    storageHash: EMPTY_STORAGE_ROOT,
    codeHash: EMPTY_CODE_HASH,
    proofDepth: proof.accountProof?.length ?? 0,
    reason,
  });

  try {
    if (!proof || !Array.isArray(proof.accountProof) || proof.accountProof.length === 0) {
      return baseFail('MPT_PROOF_EMPTY');
    }
    if (proof.address && proof.address.toLowerCase() !== normAddr) {
      return baseFail('MPT_ADDRESS_MISMATCH');
    }

    const keyHash = keccak256(getBytes(normAddr));
    const keyNibbles = bytesToNibbles(getBytes(keyHash));

    let expectedNodeRef: string = normRoot;
    let nibbleOffset = 0;

    for (let i = 0; i < proof.accountProof.length; i++) {
      const nodeHex = proof.accountProof[i];
      const nodeBytes = getBytes(nodeHex);

      // Verify cryptographic commitment to expectedNodeRef (root or parent reference)
      if (i === 0 || nodeBytes.length >= 32) {
        const computedHash = keccak256(nodeBytes).toLowerCase();
        if (computedHash !== expectedNodeRef) {
          return baseFail(`MPT_NODE_HASH_MISMATCH_AT_DEPTH_${i}`);
        }
      } else {
        // Inline embedded RLP node (< 32 bytes)
        if (hexlify(nodeBytes).toLowerCase() !== expectedNodeRef) {
          return baseFail(`MPT_INLINE_NODE_MISMATCH_AT_DEPTH_${i}`);
        }
      }

      const decoded = decodeRlp(nodeBytes);
      if (!Array.isArray(decoded)) {
        return baseFail(`MPT_NON_LIST_NODE_AT_DEPTH_${i}`);
      }

      if (decoded.length === 17) {
        // Branch node: 16 nibble children + 1 value slot
        if (nibbleOffset === keyNibbles.length) {
          const valHex = decoded[16] as string;
          if (!valHex || valHex === '0x') {
            return verifyEmptyAccountMatchesClaim(normAddr, normRoot, proof, i + 1);
          }
          return verifyDecodedAccountMatchesClaim(normAddr, normRoot, valHex, proof, i + 1);
        }
        const nextNibble = keyNibbles[nibbleOffset];
        nibbleOffset += 1;
        const child = decoded[nextNibble];
        if (!child || child === '0x') {
          // Canonical non-existence proof (empty EOA on chain!)
          if (i !== proof.accountProof.length - 1) {
            return baseFail('MPT_TRAILING_NODES_AFTER_EMPTY_BRANCH');
          }
          return verifyEmptyAccountMatchesClaim(normAddr, normRoot, proof, i + 1);
        }
        expectedNodeRef = typeof child === 'string' ? child.toLowerCase() : encodeRlp(child).toLowerCase();
      } else if (decoded.length === 2) {
        // Extension or Leaf node
        const compactBytes = getBytes(decoded[0] as string);
        const { isLeaf, nibbles: nodeNibbles } = decodeCompactPath(compactBytes);

        // Compare nibbles against keyNibbles starting at nibbleOffset
        let shared = true;
        if (nibbleOffset + nodeNibbles.length > keyNibbles.length) {
          shared = false;
        } else {
          for (let j = 0; j < nodeNibbles.length; j++) {
            if (keyNibbles[nibbleOffset + j] !== nodeNibbles[j]) {
              shared = false;
              break;
            }
          }
        }

        if (isLeaf) {
          if (i !== proof.accountProof.length - 1) {
            return baseFail('MPT_TRAILING_NODES_AFTER_LEAF');
          }
          if (!shared || nibbleOffset + nodeNibbles.length !== keyNibbles.length) {
            // Canonical non-existence proof (divergent leaf path)
            return verifyEmptyAccountMatchesClaim(normAddr, normRoot, proof, i + 1);
          }
          const rlpAccountHex = decoded[1] as string;
          return verifyDecodedAccountMatchesClaim(normAddr, normRoot, rlpAccountHex, proof, i + 1);
        } else {
          // Extension node
          if (!shared) {
            if (i !== proof.accountProof.length - 1) {
              return baseFail('MPT_TRAILING_NODES_AFTER_DIVERGENT_EXT');
            }
            return verifyEmptyAccountMatchesClaim(normAddr, normRoot, proof, i + 1);
          }
          nibbleOffset += nodeNibbles.length;
          const child = decoded[1];
          expectedNodeRef = typeof child === 'string' ? child.toLowerCase() : encodeRlp(child).toLowerCase();
        }
      } else {
        return baseFail(`MPT_INVALID_NODE_ARITY_${decoded.length}_AT_DEPTH_${i}`);
      }
    }

    return baseFail('MPT_PROOF_INCOMPLETE');
  } catch (err) {
    return baseFail(`MPT_EXCEPTION: ${err instanceof Error ? err.message : String(err)}`);
  }
}

function verifyEmptyAccountMatchesClaim(
  normAddr: string,
  normRoot: string,
  proof: Eip1186AccountProofResponse,
  proofDepth: number
): VerifiedMptAccount {
  const claimedBal = BigInt(proof.balance || '0x0');
  const claimedNonce = BigInt(proof.nonce || '0x0');
  const ZERO32 = '0x' + '00'.repeat(32);
  const claimedCode = proof.codeHash ? normalizeHash32(proof.codeHash) : ZERO32;
  const claimedStorage = proof.storageHash ? normalizeHash32(proof.storageHash) : ZERO32;
  const codeOk = claimedCode === ZERO32 || claimedCode === EMPTY_CODE_HASH;
  const storageOk = claimedStorage === ZERO32 || claimedStorage === EMPTY_STORAGE_ROOT;
  if (claimedBal !== 0n || claimedNonce !== 0n || !codeOk || !storageOk) {
    return {
      verified: false,
      exists: false,
      address: normAddr,
      stateRoot: normRoot,
      nonce: 0n,
      balanceWei: 0n,
      storageHash: EMPTY_STORAGE_ROOT,
      codeHash: EMPTY_CODE_HASH,
      proofDepth,
      reason: `MPT_SPOOF_DETECTED: proof shows empty account but RPC claimed balance=${claimedBal} nonce=${claimedNonce} codeHash=${claimedCode}`,
    };
  }
  return {
    verified: true,
    exists: false,
    address: normAddr,
    stateRoot: normRoot,
    nonce: 0n,
    balanceWei: 0n,
    storageHash: EMPTY_STORAGE_ROOT,
    codeHash: EMPTY_CODE_HASH,
    proofDepth,
  };
}

function verifyDecodedAccountMatchesClaim(
  normAddr: string,
  normRoot: string,
  rlpAccountHex: string,
  proof: Eip1186AccountProofResponse,
  proofDepth: number
): VerifiedMptAccount {
  const acct = decodeRlpAccountTuple(rlpAccountHex);
  const claimedBal = BigInt(proof.balance || '0x0');
  const claimedNonce = BigInt(proof.nonce || '0x0');
  const claimedStorage = normalizeHash32(proof.storageHash || EMPTY_STORAGE_ROOT);
  const claimedCode = normalizeHash32(proof.codeHash || EMPTY_CODE_HASH);

  if (
    acct.balanceWei !== claimedBal ||
    acct.nonce !== claimedNonce ||
    acct.storageHash !== claimedStorage ||
    acct.codeHash !== claimedCode
  ) {
    return {
      verified: false,
      exists: true,
      address: normAddr,
      stateRoot: normRoot,
      nonce: acct.nonce,
      balanceWei: acct.balanceWei,
      storageHash: acct.storageHash,
      codeHash: acct.codeHash,
      proofDepth,
      reason: `MPT_SPOOF_DETECTED: RLP(bal=${acct.balanceWei},nonce=${acct.nonce}) != RPC(bal=${claimedBal},nonce=${claimedNonce})`,
    };
  }

  return {
    verified: true,
    exists: true,
    address: normAddr,
    stateRoot: normRoot,
    nonce: acct.nonce,
    balanceWei: acct.balanceWei,
    storageHash: acct.storageHash,
    codeHash: acct.codeHash,
    proofDepth,
  };
}

export function formatBlockHex(blockNumber: number | bigint): string {
  return toBeHex(blockNumber);
}
