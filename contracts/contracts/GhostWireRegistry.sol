// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title GhostWireRegistry v4.0 — On-Chain Enforced Dual-Exit Disjoint Nym Mixnet,
 *        k-Anonymous EIP-1186 MPT Proof, E2E X25519 Agent Cipher & 13-Vector Escape Attestation Ledger
 *
 * @notice Era-Defining On-Chain Consensus Invariants (EIP-712 Version 4):
 *   1. Machine-Enforced Dual-Exit Disjointness:
 *      `readNymNodeId != broadcastNymNodeId` AND pairwise-distinct
 *      `clearnetIpHash != readExitIpHash != broadcastExitIpHash` — impossible to attest a single-exit tunnel!
 *   2. Zero-Leak & 13-Vector Escape Matrix Enforcement:
 *      `leakCount == 0` AND `escapeVectorsBlocked >= 13`.
 *   3. Cryptographic State-Integrity Quorum:
 *      `mptProofVerified == true`, `mptStateRoot != 0`, `crossRpcQuorum >= 2`, `multiChainCount >= 1`.
 *   4. E2E X25519/AES-256-GCM ERC-8004 Agent Cipher Binding:
 *      `e2eCipherCommitment != bytes32(0)` commits to authenticated X25519 agent invocation proof.
 *   5. Anti-Replay & Anti-Frontrun:
 *      256-block BSC `blockhash` challenge, sequential `auditorNonce`, `expectedSubmitter == msg.sender`,
 *      per-auditor `transcriptHash` namespace, and indexed per-auditor history immune to feed eviction.
 */
contract GhostWireRegistry {
    bytes32 public constant EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 public constant ATTESTATION_TYPEHASH = keccak256(
        "DualExitRoutingAttestation(address auditor,address expectedSubmitter,uint256 nonce,uint256 challengeBlockNumber,bytes32 challengeBlockHash,bytes32 clearnetIpHash,bytes32 readExitIpHash,bytes32 broadcastExitIpHash,uint32 readNymNodeId,uint32 broadcastNymNodeId,uint8 flowCount,uint8 leakCount,uint8 kAnonymity,uint8 escapeVectorsBlocked,bytes32 mptStateRoot,uint8 crossRpcQuorum,uint8 multiChainCount,bool mptProofVerified,bytes32 e2eCipherCommitment,bytes32 transcriptHash)"
    );
    uint256 private constant SECP256K1N_HALF = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    uint256 public constant CHALLENGE_WINDOW_BLOCKS = 250;
    uint8 public constant MIN_FLOW_COUNT = 3;
    uint8 public constant MIN_K_ANONYMITY = 2;
    uint8 public constant MIN_QUORUM = 2;
    uint8 public constant MIN_ESCAPE_VECTORS = 13;

    struct DualExitAttestationInput {
        address auditor;
        address expectedSubmitter;
        uint256 nonce;
        uint256 challengeBlockNumber;
        bytes32 challengeBlockHash;
        bytes32 clearnetIpHash;
        bytes32 readExitIpHash;
        bytes32 broadcastExitIpHash;
        uint32 readNymNodeId;
        uint32 broadcastNymNodeId;
        uint8 flowCount;
        uint8 leakCount;
        uint8 kAnonymity;
        uint8 escapeVectorsBlocked;
        bytes32 mptStateRoot;
        uint8 crossRpcQuorum;
        uint8 multiChainCount;
        bool mptProofVerified;
        bytes32 e2eCipherCommitment;
        bytes32 transcriptHash;
    }

    struct RoutingAttestation {
        uint256 id;
        address auditor;
        address submitter;
        uint256 nonce;
        uint256 challengeBlockNumber;
        bytes32 challengeBlockHash;
        bytes32 clearnetIpHash;
        bytes32 readExitIpHash;
        bytes32 broadcastExitIpHash;
        uint32 readNymNodeId;
        uint32 broadcastNymNodeId;
        uint8 flowCount;
        uint8 kAnonymity;
        uint8 escapeVectorsBlocked;
        bytes32 mptStateRoot;
        uint8 crossRpcQuorum;
        uint8 multiChainCount;
        bool mptProofVerified;
        bytes32 e2eCipherCommitment;
        bytes32 transcriptHash;
        uint64 recordedAt;
    }

    uint256 public attestationCount;
    uint256 public splitTransferCount;
    mapping(uint256 => RoutingAttestation) public attestations;
    mapping(address => uint256[]) private _auditorAttestationIds;
    mapping(address => mapping(bytes32 => bool)) public usedTranscriptByAuditor;
    mapping(address => uint256) public auditorNonce;

    event DualExitRoutingAttested(
        uint256 indexed id,
        address indexed auditor,
        address indexed submitter,
        uint32 readNymNodeId,
        uint32 broadcastNymNodeId,
        uint8 escapeVectorsBlocked,
        bytes32 mptStateRoot,
        bytes32 e2eCipherCommitment,
        bytes32 transcriptHash
    );

    event PrivateSplitTransfer(
        uint256 indexed transferId,
        address indexed sender,
        address indexed recipient,
        uint256 amountWei,
        bytes32 sessionTag,
        uint64 timestamp
    );

    error ZeroAddress();
    error InvalidSignature();
    error UnauthorizedSubmitter();
    error InvalidNonce();
    error StaleChallengeBlock();
    error ChallengeHashMismatch();
    error ClearnetLeakDetected();
    error SingleExitViolation();
    error IpMaskingNotProven();
    error InvalidNymNodeId();
    error InsufficientFlowCoverage();
    error InsufficientAnonymitySet();
    error InsufficientEscapeMatrix();
    error MptProofRequired();
    error InsufficientCrossRpcQuorum();
    error InvalidMultiChainCount();
    error E2ECipherCommitmentRequired();
    error TranscriptAlreadyRecorded();
    error ZeroTransferValue();
    error TransferFailed();
    error DirectTransferNotAllowed();

    function domainSeparator() public view returns (bytes32) {
        return keccak256(
            abi.encode(
                EIP712_DOMAIN_TYPEHASH,
                keccak256("GhostWireRegistry"),
                keccak256("4"),
                block.chainid,
                address(this)
            )
        );
    }

    function getLiveChallenge()
        external
        view
        returns (uint256 challengeBlockNumber, bytes32 challengeBlockHash)
    {
        require(block.number > 0, "Genesis block");
        challengeBlockNumber = block.number - 1;
        challengeBlockHash = blockhash(challengeBlockNumber);
    }

    function computeDigest(DualExitAttestationInput calldata input) public view returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(
                ATTESTATION_TYPEHASH,
                input.auditor,
                input.expectedSubmitter,
                input.nonce,
                input.challengeBlockNumber,
                input.challengeBlockHash,
                input.clearnetIpHash,
                input.readExitIpHash,
                input.broadcastExitIpHash,
                input.readNymNodeId,
                input.broadcastNymNodeId,
                input.flowCount,
                input.leakCount,
                input.kAnonymity,
                input.escapeVectorsBlocked,
                input.mptStateRoot,
                input.crossRpcQuorum,
                input.multiChainCount,
                input.mptProofVerified,
                input.e2eCipherCommitment,
                input.transcriptHash
            )
        );
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
    }

    function _recoverStrict(bytes32 digest, bytes calldata sig) internal pure returns (address) {
        if (sig.length != 65) revert InvalidSignature();
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := calldataload(sig.offset)
            s := calldataload(add(sig.offset, 32))
            v := byte(0, calldataload(add(sig.offset, 64)))
        }
        if (v < 27) v += 27;
        if ((v != 27 && v != 28) || uint256(s) > SECP256K1N_HALF) revert InvalidSignature();
        address recovered = ecrecover(digest, v, r, s);
        if (recovered == address(0)) revert InvalidSignature();
        return recovered;
    }

    function recordDualExitAttestation(
        DualExitAttestationInput calldata input,
        bytes calldata signature
    ) external returns (uint256 id) {
        if (input.auditor == address(0) || input.expectedSubmitter == address(0)) revert ZeroAddress();
        if (msg.sender != input.expectedSubmitter) revert UnauthorizedSubmitter();
        if (input.nonce != auditorNonce[input.auditor]) revert InvalidNonce();
        if (input.leakCount != 0) revert ClearnetLeakDetected();
        if (input.readNymNodeId == 0 || input.broadcastNymNodeId == 0) revert InvalidNymNodeId();
        // ERA-DEFINING ON-CHAIN INVARIANT: Read Exit Node & Broadcast Exit Node MUST BE STRICTLY DISJOINT!
        if (input.readNymNodeId == input.broadcastNymNodeId) revert SingleExitViolation();
        if (
            input.clearnetIpHash == bytes32(0) ||
            input.readExitIpHash == bytes32(0) ||
            input.broadcastExitIpHash == bytes32(0) ||
            input.clearnetIpHash == input.readExitIpHash ||
            input.clearnetIpHash == input.broadcastExitIpHash
        ) revert IpMaskingNotProven();
        if (input.readExitIpHash == input.broadcastExitIpHash) revert SingleExitViolation();
        if (input.flowCount < MIN_FLOW_COUNT) revert InsufficientFlowCoverage();
        if (input.kAnonymity < MIN_K_ANONYMITY) revert InsufficientAnonymitySet();
        if (input.escapeVectorsBlocked < MIN_ESCAPE_VECTORS) revert InsufficientEscapeMatrix();
        if (!input.mptProofVerified || input.mptStateRoot == bytes32(0)) revert MptProofRequired();
        if (input.crossRpcQuorum < MIN_QUORUM) revert InsufficientCrossRpcQuorum();
        if (input.multiChainCount == 0) revert InvalidMultiChainCount();
        if (input.e2eCipherCommitment == bytes32(0)) revert E2ECipherCommitmentRequired();
        if (input.transcriptHash == bytes32(0) || usedTranscriptByAuditor[input.auditor][input.transcriptHash]) {
            revert TranscriptAlreadyRecorded();
        }
        if (
            input.challengeBlockNumber >= block.number ||
            block.number - input.challengeBlockNumber > CHALLENGE_WINDOW_BLOCKS
        ) {
            revert StaleChallengeBlock();
        }
        bytes32 expectedHash = blockhash(input.challengeBlockNumber);
        if (expectedHash == bytes32(0) || expectedHash != input.challengeBlockHash) {
            revert ChallengeHashMismatch();
        }

        bytes32 digest = computeDigest(input);
        address recovered = _recoverStrict(digest, signature);
        if (recovered != input.auditor) revert InvalidSignature();

        auditorNonce[input.auditor] = input.nonce + 1;
        usedTranscriptByAuditor[input.auditor][input.transcriptHash] = true;

        id = ++attestationCount;
        attestations[id] = RoutingAttestation({
            id: id,
            auditor: input.auditor,
            submitter: msg.sender,
            nonce: input.nonce,
            challengeBlockNumber: input.challengeBlockNumber,
            challengeBlockHash: input.challengeBlockHash,
            clearnetIpHash: input.clearnetIpHash,
            readExitIpHash: input.readExitIpHash,
            broadcastExitIpHash: input.broadcastExitIpHash,
            readNymNodeId: input.readNymNodeId,
            broadcastNymNodeId: input.broadcastNymNodeId,
            flowCount: input.flowCount,
            kAnonymity: input.kAnonymity,
            escapeVectorsBlocked: input.escapeVectorsBlocked,
            mptStateRoot: input.mptStateRoot,
            crossRpcQuorum: input.crossRpcQuorum,
            multiChainCount: input.multiChainCount,
            mptProofVerified: input.mptProofVerified,
            e2eCipherCommitment: input.e2eCipherCommitment,
            transcriptHash: input.transcriptHash,
            recordedAt: uint64(block.timestamp)
        });
        _auditorAttestationIds[input.auditor].push(id);

        emit DualExitRoutingAttested(
            id,
            input.auditor,
            msg.sender,
            input.readNymNodeId,
            input.broadcastNymNodeId,
            input.escapeVectorsBlocked,
            input.mptStateRoot,
            input.e2eCipherCommitment,
            input.transcriptHash
        );
    }

    function sendPrivateSplitTransfer(
        address payable recipient,
        bytes32 sessionTag
    ) external payable returns (uint256 transferId) {
        if (recipient == address(0)) revert ZeroAddress();
        if (msg.value == 0) revert ZeroTransferValue();

        transferId = ++splitTransferCount;
        emit PrivateSplitTransfer(
            transferId,
            msg.sender,
            recipient,
            msg.value,
            sessionTag,
            uint64(block.timestamp)
        );

        (bool ok, ) = recipient.call{value: msg.value}("");
        if (!ok) revert TransferFailed();
    }

    function getRecentAttestations(uint256 maxCount)
        external
        view
        returns (RoutingAttestation[] memory list)
    {
        uint256 total = attestationCount;
        if (total == 0 || maxCount == 0) return new RoutingAttestation[](0);
        uint256 count = maxCount < total ? maxCount : total;
        list = new RoutingAttestation[](count);
        for (uint256 i = 0; i < count; i++) {
            list[i] = attestations[total - i];
        }
    }

    function getAttestationsByAuditor(address auditor, uint256 maxCount)
        external
        view
        returns (RoutingAttestation[] memory list)
    {
        uint256[] storage ids = _auditorAttestationIds[auditor];
        uint256 total = ids.length;
        if (total == 0 || maxCount == 0) return new RoutingAttestation[](0);
        uint256 count = maxCount < total ? maxCount : total;
        list = new RoutingAttestation[](count);
        for (uint256 i = 0; i < count; i++) {
            list[i] = attestations[ids[total - 1 - i]];
        }
    }

    receive() external payable {
        revert DirectTransferNotAllowed();
    }
}
