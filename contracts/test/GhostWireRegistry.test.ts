import { expect } from 'chai';
import { ethers } from 'hardhat';

const DUAL_EXIT_ATTESTATION_TYPES = {
  DualExitRoutingAttestation: [
    { name: 'auditor', type: 'address' },
    { name: 'expectedSubmitter', type: 'address' },
    { name: 'nonce', type: 'uint256' },
    { name: 'challengeBlockNumber', type: 'uint256' },
    { name: 'challengeBlockHash', type: 'bytes32' },
    { name: 'clearnetIpHash', type: 'bytes32' },
    { name: 'readExitIpHash', type: 'bytes32' },
    { name: 'broadcastExitIpHash', type: 'bytes32' },
    { name: 'readNymNodeId', type: 'uint32' },
    { name: 'broadcastNymNodeId', type: 'uint32' },
    { name: 'flowCount', type: 'uint8' },
    { name: 'leakCount', type: 'uint8' },
    { name: 'kAnonymity', type: 'uint8' },
    { name: 'escapeVectorsBlocked', type: 'uint8' },
    { name: 'mptStateRoot', type: 'bytes32' },
    { name: 'crossRpcQuorum', type: 'uint8' },
    { name: 'multiChainCount', type: 'uint8' },
    { name: 'mptProofVerified', type: 'bool' },
    { name: 'e2eCipherCommitment', type: 'bytes32' },
    { name: 'transcriptHash', type: 'bytes32' },
  ],
};

describe('GhostWireRegistry v4.0 — On-Chain Enforced Dual-Exit Disjoint Nym + 13-Vector Escape + E2E X25519 Suite', () => {
  async function deployFixture() {
    const [deployer, auditor, relayer, recipient, attacker] = await ethers.getSigners();
    const Factory = await ethers.getContractFactory('GhostWireRegistry');
    const registry = await Factory.deploy();
    await registry.waitForDeployment();
    const addr = await registry.getAddress();
    const { chainId } = await ethers.provider.getNetwork();

    const domain = {
      name: 'GhostWireRegistry',
      version: '4',
      chainId,
      verifyingContract: addr,
    };

    return { registry, addr, domain, deployer, auditor, relayer, recipient, attacker };
  }

  async function buildValidAttestation(
    registry: any,
    auditorAddr: string,
    tag = 'session-v4-1',
    expectedSubmitter?: string
  ) {
    const [challengeBlockNumber, challengeBlockHash] = await registry.getLiveChallenge();
    const nonce = await registry.auditorNonce(auditorAddr);
    const salt = ethers.hexlify(ethers.randomBytes(32));
    return {
      auditor: auditorAddr,
      expectedSubmitter: expectedSubmitter ?? auditorAddr,
      nonce,
      challengeBlockNumber,
      challengeBlockHash,
      clearnetIpHash: ethers.keccak256(ethers.solidityPacked(['bytes32', 'string'], [salt, '203.0.113.10'])),
      readExitIpHash: ethers.keccak256(ethers.solidityPacked(['bytes32', 'string'], [salt, '91.226.227.188'])),
      broadcastExitIpHash: ethers.keccak256(ethers.solidityPacked(['bytes32', 'string'], [salt, '38.45.82.84'])),
      readNymNodeId: 3274,
      broadcastNymNodeId: 3509,
      flowCount: 4,
      leakCount: 0,
      kAnonymity: 8,
      escapeVectorsBlocked: 13,
      mptStateRoot: ethers.keccak256(ethers.toUtf8Bytes('bsc-quorum-state-root-' + tag)),
      crossRpcQuorum: 2,
      multiChainCount: 4,
      mptProofVerified: true,
      e2eCipherCommitment: ethers.keccak256(ethers.toUtf8Bytes('x25519-aes256gcm-agent-proof-' + tag)),
      transcriptHash: ethers.keccak256(ethers.toUtf8Bytes(tag)),
    };
  }

  it('1. Records a valid EIP-712 v4 Dual-Exit Disjoint Nym Attestation with sequential nonce & submitter binding', async () => {
    const { registry, domain, auditor, relayer } = await deployFixture();
    const input = await buildValidAttestation(registry, auditor.address, 'dual-exit-1', relayer.address);
    const sig = await auditor.signTypedData(domain, DUAL_EXIT_ATTESTATION_TYPES, input);

    const tx = await registry.connect(relayer).recordDualExitAttestation(input, sig);
    await tx.wait();

    expect(await registry.attestationCount()).to.equal(1n);
    expect(await registry.auditorNonce(auditor.address)).to.equal(1n);
    const recent = await registry.getRecentAttestations(5);
    expect(recent.length).to.equal(1);
    expect(recent[0].readNymNodeId).to.equal(3274n);
    expect(recent[0].broadcastNymNodeId).to.equal(3509n);
    expect(recent[0].escapeVectorsBlocked).to.equal(13n);
  });

  it('2. [v4.0 ERA-DEFINING INVARIANT] Reverts SingleExitViolation if readNymNodeId == broadcastNymNodeId OR readExitIpHash == broadcastExitIpHash', async () => {
    const { registry, domain, auditor } = await deployFixture();
    const sameNode = await buildValidAttestation(registry, auditor.address, 'same-node');
    sameNode.broadcastNymNodeId = sameNode.readNymNodeId;
    const sig1 = await auditor.signTypedData(domain, DUAL_EXIT_ATTESTATION_TYPES, sameNode);
    await expect(registry.connect(auditor).recordDualExitAttestation(sameNode, sig1)).to.be.revertedWithCustomError(
      registry,
      'SingleExitViolation'
    );

    const sameExitIp = await buildValidAttestation(registry, auditor.address, 'same-exit-ip');
    sameExitIp.broadcastExitIpHash = sameExitIp.readExitIpHash;
    const sig2 = await auditor.signTypedData(domain, DUAL_EXIT_ATTESTATION_TYPES, sameExitIp);
    await expect(registry.connect(auditor).recordDualExitAttestation(sameExitIp, sig2)).to.be.revertedWithCustomError(
      registry,
      'SingleExitViolation'
    );
  });

  it('3. [v4.0 BREAKTHROUGH] Reverts InsufficientEscapeMatrix (<13 vectors) & E2ECipherCommitmentRequired (bytes32(0))', async () => {
    const { registry, domain, auditor } = await deployFixture();
    const lowEscape = await buildValidAttestation(registry, auditor.address, 'low-escape');
    lowEscape.escapeVectorsBlocked = 12;
    const sig1 = await auditor.signTypedData(domain, DUAL_EXIT_ATTESTATION_TYPES, lowEscape);
    await expect(registry.connect(auditor).recordDualExitAttestation(lowEscape, sig1)).to.be.revertedWithCustomError(
      registry,
      'InsufficientEscapeMatrix'
    );

    const noE2e = await buildValidAttestation(registry, auditor.address, 'no-e2e');
    noE2e.e2eCipherCommitment = ethers.ZeroHash;
    const sig2 = await auditor.signTypedData(domain, DUAL_EXIT_ATTESTATION_TYPES, noE2e);
    await expect(registry.connect(auditor).recordDualExitAttestation(noE2e, sig2)).to.be.revertedWithCustomError(
      registry,
      'E2ECipherCommitmentRequired'
    );
  });

  it('4. Rejects out-of-order auditor nonce, clearnet leakCount > 0, and unmasked clearnet IP', async () => {
    const { registry, domain, auditor } = await deployFixture();
    const badNonce = await buildValidAttestation(registry, auditor.address, 'bad-nonce');
    badNonce.nonce = 99n;
    const sig1 = await auditor.signTypedData(domain, DUAL_EXIT_ATTESTATION_TYPES, badNonce);
    await expect(registry.connect(auditor).recordDualExitAttestation(badNonce, sig1)).to.be.revertedWithCustomError(
      registry,
      'InvalidNonce'
    );

    const leaked = await buildValidAttestation(registry, auditor.address, 'leaked');
    leaked.leakCount = 1;
    const sig2 = await auditor.signTypedData(domain, DUAL_EXIT_ATTESTATION_TYPES, leaked);
    await expect(registry.connect(auditor).recordDualExitAttestation(leaked, sig2)).to.be.revertedWithCustomError(
      registry,
      'ClearnetLeakDetected'
    );

    const sameClear = await buildValidAttestation(registry, auditor.address, 'same-clear');
    sameClear.readExitIpHash = sameClear.clearnetIpHash;
    const sig3 = await auditor.signTypedData(domain, DUAL_EXIT_ATTESTATION_TYPES, sameClear);
    await expect(registry.connect(auditor).recordDualExitAttestation(sameClear, sig3)).to.be.revertedWithCustomError(
      registry,
      'IpMaskingNotProven'
    );
  });

  it('5. Rejects forged EIP-712 signature, stale challenge blockhash, and unauthorized submitter front-run', async () => {
    const { registry, domain, auditor, relayer, attacker } = await deployFixture();
    const forged = await buildValidAttestation(registry, auditor.address, 'forged', auditor.address);
    const atkSig = await attacker.signTypedData(domain, DUAL_EXIT_ATTESTATION_TYPES, forged);
    await expect(registry.connect(auditor).recordDualExitAttestation(forged, atkSig)).to.be.revertedWithCustomError(
      registry,
      'InvalidSignature'
    );

    const badBlock = await buildValidAttestation(registry, auditor.address, 'bad-block', auditor.address);
    badBlock.challengeBlockHash = ethers.keccak256(ethers.toUtf8Bytes('fake'));
    const sig2 = await auditor.signTypedData(domain, DUAL_EXIT_ATTESTATION_TYPES, badBlock);
    await expect(registry.connect(auditor).recordDualExitAttestation(badBlock, sig2)).to.be.revertedWithCustomError(
      registry,
      'ChallengeHashMismatch'
    );

    const bound = await buildValidAttestation(registry, auditor.address, 'bound', relayer.address);
    const sig3 = await auditor.signTypedData(domain, DUAL_EXIT_ATTESTATION_TYPES, bound);
    await expect(registry.connect(attacker).recordDualExitAttestation(bound, sig3)).to.be.revertedWithCustomError(
      registry,
      'UnauthorizedSubmitter'
    );
  });

  it('6. Cross-auditor transcriptHash namespace isolation + per-auditor history immune to eviction griefing', async () => {
    const { registry, domain, auditor, attacker } = await deployFixture();
    const sharedTag = 'victim-transcript-v4';
    const victimInput = await buildValidAttestation(registry, auditor.address, sharedTag, auditor.address);
    const victimSig = await auditor.signTypedData(domain, DUAL_EXIT_ATTESTATION_TYPES, victimInput);

    // Attacker front-runs with identical transcriptHash
    const atkInput = await buildValidAttestation(registry, attacker.address, sharedTag, attacker.address);
    const atkSig = await attacker.signTypedData(domain, DUAL_EXIT_ATTESTATION_TYPES, atkInput);
    await registry.connect(attacker).recordDualExitAttestation(atkInput, atkSig);

    // Victim STILL succeeds!
    await expect(registry.connect(auditor).recordDualExitAttestation(victimInput, victimSig)).to.emit(
      registry,
      'DualExitRoutingAttested'
    );

    // Victim replaying same transcriptHash fails
    const replay = await buildValidAttestation(registry, auditor.address, sharedTag, auditor.address);
    const replaySig = await auditor.signTypedData(domain, DUAL_EXIT_ATTESTATION_TYPES, replay);
    await expect(registry.connect(auditor).recordDualExitAttestation(replay, replaySig)).to.be.revertedWithCustomError(
      registry,
      'TranscriptAlreadyRecorded'
    );

    // Attacker spams 3 more records to evict global feed; per-auditor query still returns victim!
    for (let i = 0; i < 3; i++) {
      const spam = await buildValidAttestation(registry, attacker.address, `spam-${i}`, attacker.address);
      const sig = await attacker.signTypedData(domain, DUAL_EXIT_ATTESTATION_TYPES, spam);
      await registry.connect(attacker).recordDualExitAttestation(spam, sig);
    }
    const byAuditor = await registry.getAttestationsByAuditor(auditor.address, 5);
    expect(byAuditor.length).to.equal(1);
    expect(byAuditor[0].transcriptHash).to.equal(victimInput.transcriptHash);
  });

  it('7. Rejects unverified EIP-1186 MPT proof, quorum < 2, flowCount < 3, kAnonymity < 2, and direct plain BNB transfers', async () => {
    const { registry, addr, domain, auditor, deployer } = await deployFixture();
    const noMpt = await buildValidAttestation(registry, auditor.address, 'no-mpt');
    noMpt.mptProofVerified = false;
    await expect(
      registry.connect(auditor).recordDualExitAttestation(noMpt, await auditor.signTypedData(domain, DUAL_EXIT_ATTESTATION_TYPES, noMpt))
    ).to.be.revertedWithCustomError(registry, 'MptProofRequired');

    const lowQ = await buildValidAttestation(registry, auditor.address, 'low-q');
    lowQ.crossRpcQuorum = 1;
    await expect(
      registry.connect(auditor).recordDualExitAttestation(lowQ, await auditor.signTypedData(domain, DUAL_EXIT_ATTESTATION_TYPES, lowQ))
    ).to.be.revertedWithCustomError(registry, 'InsufficientCrossRpcQuorum');

    const lowFlow = await buildValidAttestation(registry, auditor.address, 'low-f');
    lowFlow.flowCount = 2;
    await expect(
      registry.connect(auditor).recordDualExitAttestation(lowFlow, await auditor.signTypedData(domain, DUAL_EXIT_ATTESTATION_TYPES, lowFlow))
    ).to.be.revertedWithCustomError(registry, 'InsufficientFlowCoverage');

    const lowK = await buildValidAttestation(registry, auditor.address, 'low-k');
    lowK.kAnonymity = 1;
    await expect(
      registry.connect(auditor).recordDualExitAttestation(lowK, await auditor.signTypedData(domain, DUAL_EXIT_ATTESTATION_TYPES, lowK))
    ).to.be.revertedWithCustomError(registry, 'InsufficientAnonymitySet');

    await expect(
      deployer.sendTransaction({ to: addr, value: ethers.parseEther('0.001') })
    ).to.be.revertedWithCustomError(registry, 'DirectTransferNotAllowed');
  });

  it('8. Executes Split-Circuit BNB transfer & emits verifiable session tag', async () => {
    const { registry, deployer, recipient } = await deployFixture();
    const before = await ethers.provider.getBalance(recipient.address);
    const amount = ethers.parseEther('0.001');
    const tag = ethers.keccak256(ethers.toUtf8Bytes('nym-dual-exit-v4-demo'));

    await expect(
      registry.connect(deployer).sendPrivateSplitTransfer(recipient.address, tag, { value: amount })
    ).to.emit(registry, 'PrivateSplitTransfer');

    const after = await ethers.provider.getBalance(recipient.address);
    expect(after - before).to.equal(amount);
    expect(await registry.splitTransferCount()).to.equal(1n);
  });
});
