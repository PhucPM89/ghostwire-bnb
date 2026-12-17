// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title GhostWireRegistry (Red-Team Hardened v2.0)
 * @notice On-chain EIP-712 Nym Mixnet Routing Attestation Registry & Network-Layer Metadata-Protected
 *         Split-Circuit BNB Transfer Forwarder for BNB Chain.
 * @dev Red-Team v2.0 Security Hardening:
 *      - [HIGH-2 FIXED] Binds `expectedSubmitter` inside EIP-712 signed struct (defeats mempool front-running).
 *      - [HIGH-2 FIXED] Adds per-auditor indexed lookup `getAttestationsByAuditor()` (defeats dashboard eviction griefing).
 *      - [HIGH-2 FIXED] Strict CEI event ordering in `sendPrivateSplitTransfer` + honest NatSpec (network-layer forwarder, not mixer).
 *      - EIP-2 low-s guard, fork-safe `domainSeparator()`, 256-block BSC blockhash freshness & `leakCount == 0`.
 */
contract GhostWireRegistry {
    bytes32 public constant EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");

    bytes32 public constant ATTESTATION_TYPEHASH =
        keccak256(
            "RoutingAttestation(address auditor,address expectedSubmitter,uint256 nonce,uint256 challengeBlockNumber,bytes32 challengeBlockHash,bytes32 clearnetIpHash,bytes32 exitIpHash,uint32 nymNodeId,uint8 flowCount,uint8 leakCount,uint8 kAnonymity,bytes32 transcriptHash)"
        );

    bytes32 private constant NAME_HASH = keccak256(bytes("GhostWireRegistry"));
    bytes32 private constant VERSION_HASH = keccak256(bytes("2"));

    uint256 private immutable INITIAL_CHAIN_ID;
    bytes32 private immutable INITIAL_DOMAIN_SEPARATOR;

    struct AttestationInput {
        address auditor;
        address expectedSubmitter;
        uint256 nonce;
        uint256 challengeBlockNumber;
        bytes32 challengeBlockHash;
        bytes32 clearnetIpHash;
        bytes32 exitIpHash;
        uint32 nymNodeId;
        uint8 flowCount;
        uint8 leakCount;
        uint8 kAnonymity;
        bytes32 transcriptHash;
    }

    struct AttestationRecord {
        uint256 id;
        address auditor;
        address submitter;
        uint256 nonce;
        uint256 challengeBlockNumber;
        bytes32 challengeBlockHash;
        bytes32 clearnetIpHash;
        bytes32 exitIpHash;
        uint32 nymNodeId;
        uint8 flowCount;
        uint8 kAnonymity;
        bytes32 transcriptHash;
        uint64 recordedAt;
    }

    uint256 public attestationCount;
    uint256 public splitTransferCount;
    mapping(uint256 => AttestationRecord) public attestations;
    mapping(address => uint256[]) private _auditorAttestationIds;
    // Round-2 HIGH-4 FIX: Scope transcript replay protection per-auditor so an attacker
    // observing a victim's transcriptHash in mempool can NEVER front-run & burn it!
    mapping(address => mapping(bytes32 => bool)) public auditorTranscriptUsed;
    mapping(address => uint256) public auditorNonce;

    uint256 private _locked = 1;

    error InvalidAuditor();
    error UnauthorizedSubmitter();
    error InvalidNonce();
    error InvalidSignature();
    error StaleOrFutureChallengeBlock();
    error ChallengeBlockHashMismatch();
    error ClearnetLeakDetected();
    error IdenticalOrZeroIpHash();
    error InvalidNymNodeId();
    error InsufficientFlowCoverage();
    error InsufficientKAnonymity();
    error TranscriptAlreadyRecorded();
    error InvalidRecipient();
    error ZeroTransferAmount();
    error TransferFailed();
    error ReentrancyBlocked();
    error DirectEthNotAccepted();

    event RoutingAttested(
        uint256 indexed id,
        address indexed auditor,
        uint32 indexed nymNodeId,
        uint256 nonce,
        uint256 challengeBlockNumber,
        bytes32 exitIpHash,
        uint8 flowCount,
        uint8 kAnonymity,
        bytes32 transcriptHash
    );

    event SplitCircuitTransferExecuted(
        uint256 indexed transferId,
        address indexed sender,
        address indexed recipient,
        uint256 amountWei,
        bytes32 sessionTag,
        uint64 timestamp
    );

    modifier nonReentrant() {
        if (_locked != 1) revert ReentrancyBlocked();
        _locked = 2;
        _;
        _locked = 1;
    }

    constructor() {
        INITIAL_CHAIN_ID = block.chainid;
        INITIAL_DOMAIN_SEPARATOR = _computeDomainSeparator();
    }

    receive() external payable {
        revert DirectEthNotAccepted();
    }

    fallback() external payable {
        revert DirectEthNotAccepted();
    }

    function _computeDomainSeparator() internal view returns (bytes32) {
        return keccak256(abi.encode(EIP712_DOMAIN_TYPEHASH, NAME_HASH, VERSION_HASH, block.chainid, address(this)));
    }

    /**
     * @notice Fork-safe EIP-712 Domain Separator (Audit Fix #4).
     */
    function domainSeparator() public view returns (bytes32) {
        return block.chainid == INITIAL_CHAIN_ID ? INITIAL_DOMAIN_SEPARATOR : _computeDomainSeparator();
    }

    /**
     * @notice Returns the freshest verifiable BSC block challenge anchor (block.number - 1).
     */
    function getLiveChallenge() external view returns (uint256 challengeBlockNumber, bytes32 challengeBlockHash) {
        if (block.number == 0) return (0, bytes32(0));
        challengeBlockNumber = block.number - 1;
        challengeBlockHash = blockhash(challengeBlockNumber);
    }

    /**
     * @notice Computes the EIP-712 digest for an AttestationInput struct.
     */
    function hashAttestation(AttestationInput calldata input) public view returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(
                ATTESTATION_TYPEHASH,
                input.auditor,
                input.expectedSubmitter,
                input.nonce,
                input.challengeBlockNumber,
                input.challengeBlockHash,
                input.clearnetIpHash,
                input.exitIpHash,
                input.nymNodeId,
                input.flowCount,
                input.leakCount,
                input.kAnonymity,
                input.transcriptHash
            )
        );
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
    }

    /**
     * @notice Verifies an EIP-712 signed Nym Mixnet Routing Attestation anchored to a live BSC blockhash
     *         and stores an immutable audit record on BNB Chain.
     */
    function recordRoutingAttestation(
        AttestationInput calldata input,
        bytes calldata signature
    ) external returns (uint256 id) {
        if (input.auditor == address(0)) revert InvalidAuditor();
        // Red-Team v2.0 Fix [HIGH-2]: Defeat mempool front-running by enforcing caller matches signed submitter!
        address allowedSubmitter = input.expectedSubmitter == address(0) ? input.auditor : input.expectedSubmitter;
        if (msg.sender != allowedSubmitter) revert UnauthorizedSubmitter();
        if (input.nonce != auditorNonce[input.auditor]) revert InvalidNonce();
        if (input.leakCount != 0) revert ClearnetLeakDetected();
        if (
            input.clearnetIpHash == bytes32(0) ||
            input.exitIpHash == bytes32(0) ||
            input.clearnetIpHash == input.exitIpHash
        ) {
            revert IdenticalOrZeroIpHash();
        }
        if (input.nymNodeId == 0) revert InvalidNymNodeId();
        if (input.flowCount < 3) revert InsufficientFlowCoverage();
        if (input.kAnonymity < 2) revert InsufficientKAnonymity();
        if (input.transcriptHash == bytes32(0) || auditorTranscriptUsed[input.auditor][input.transcriptHash]) {
            revert TranscriptAlreadyRecorded();
        }

        if (input.challengeBlockNumber >= block.number || block.number - input.challengeBlockNumber > 256) {
            revert StaleOrFutureChallengeBlock();
        }
        bytes32 expectedHash = blockhash(input.challengeBlockNumber);
        if (expectedHash == bytes32(0) || expectedHash != input.challengeBlockHash) {
            revert ChallengeBlockHashMismatch();
        }

        bytes32 digest = hashAttestation(input);
        address recovered = _recoverSigner(digest, signature);
        if (recovered == address(0) || recovered != input.auditor) {
            revert InvalidSignature();
        }

        auditorTranscriptUsed[input.auditor][input.transcriptHash] = true;
        auditorNonce[input.auditor] = input.nonce + 1;

        id = ++attestationCount;
        _auditorAttestationIds[input.auditor].push(id);
        _storeAndEmitAttestation(id, msg.sender, input);
    }

    function _storeAndEmitAttestation(
        uint256 id,
        address submitter,
        AttestationInput calldata input
    ) internal {
        attestations[id] = AttestationRecord({
            id: id,
            auditor: input.auditor,
            submitter: submitter,
            nonce: input.nonce,
            challengeBlockNumber: input.challengeBlockNumber,
            challengeBlockHash: input.challengeBlockHash,
            clearnetIpHash: input.clearnetIpHash,
            exitIpHash: input.exitIpHash,
            nymNodeId: input.nymNodeId,
            flowCount: input.flowCount,
            kAnonymity: input.kAnonymity,
            transcriptHash: input.transcriptHash,
            recordedAt: uint64(block.timestamp)
        });

        emit RoutingAttested(
            id,
            input.auditor,
            input.nymNodeId,
            input.nonce,
            input.challengeBlockNumber,
            input.exitIpHash,
            input.flowCount,
            input.kAnonymity,
            input.transcriptHash
        );
    }

    /**
     * @notice Executes a network-layer metadata-protected Split-Circuit BNB transfer forwarder
     *         (broadcast over Nym Mixnet with an opaque random session tag; not an on-chain mixer).
     */
    function sendPrivateSplitTransfer(
        address payable recipient,
        bytes32 sessionTag
    ) external payable nonReentrant returns (uint256 transferId) {
        if (recipient == address(0)) revert InvalidRecipient();
        if (msg.value == 0) revert ZeroTransferAmount();

        transferId = ++splitTransferCount;
        emit SplitCircuitTransferExecuted(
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

    /**
     * @notice Returns up to `maxCount` most recent attestations for a specific auditor (grief-proof lookup!).
     */
    function getAttestationsByAuditor(
        address auditor,
        uint256 maxCount
    ) external view returns (AttestationRecord[] memory items) {
        uint256[] storage ids = _auditorAttestationIds[auditor];
        uint256 total = ids.length;
        if (total == 0 || maxCount == 0) {
            return new AttestationRecord[](0);
        }
        uint256 count = maxCount > total ? total : maxCount;
        if (count > 50) count = 50;
        items = new AttestationRecord[](count);
        for (uint256 i = 0; i < count; i++) {
            items[i] = attestations[ids[total - 1 - i]];
        }
    }

    /**
     * @notice Returns up to `maxCount` most recent attestations (newest first) for zero-indexer dApps.
     */
    function getRecentAttestations(uint256 maxCount) external view returns (AttestationRecord[] memory items) {
        uint256 total = attestationCount;
        if (total == 0 || maxCount == 0) {
            return new AttestationRecord[](0);
        }
        uint256 count = maxCount > total ? total : maxCount;
        if (count > 50) count = 50;
        items = new AttestationRecord[](count);
        for (uint256 i = 0; i < count; i++) {
            items[i] = attestations[total - i];
        }
    }

    function _recoverSigner(bytes32 digest, bytes calldata signature) internal pure returns (address) {
        if (signature.length != 65) return address(0);
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := calldataload(signature.offset)
            s := calldataload(add(signature.offset, 32))
            v := byte(0, calldataload(add(signature.offset, 64)))
        }
        if (v < 27) v += 27;
        if (v != 27 && v != 28) return address(0);
        if (uint256(s) > 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0) {
            return address(0);
        }
        return ecrecover(digest, v, r, s);
    }
}
