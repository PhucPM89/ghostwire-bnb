import { expect } from 'chai';
import { ethers } from 'hardhat';

const ATTESTATION_TYPES = {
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

describe('GhostWireRegistry v3.0 — Zero-Trust EIP-712 Nym + k-Anon EIP-1186 MPT & Cross-RPC Quorum Tests', () => {
  async function deployFixture() {
    const [deployer, auditor, relayer, recipient, attacker] = await ethers.getSigners();
    const Factory = await ethers.getContractFactory('GhostWireRegistry');
    const registry = await Factory.deploy();
    await registry.waitForDeployment();
    const addr = await registry.getAddress();
    const { chainId } = await ethers.provider.getNetwork();

    const domain = {
      name: 'GhostWireRegistry',
      version: '3',
      chainId,
      verifyingContract: addr,
    };

    return { registry, addr, domain, deployer, auditor, relayer, recipient, attacker };
  }

  async function buildValidAttestation(
    registry: any,
    auditorAddr: string,
    tag = 'session-1',
    expectedSubmitter: string = ethers.ZeroAddress
  ) {
    const [challengeBlockNumber, challengeBlockHash] = await registry.getLiveChallenge();
    const nonce = await registry.auditorNonce(auditorAddr);
    const salt = ethers.hexlify(ethers.randomBytes(32));
    return {
      auditor: auditorAddr,
      expectedSubmitter,
      nonce,
      challengeBlockNumber,
      challengeBlockHash,
      clearnetIpHash: ethers.keccak256(ethers.solidityPacked(['bytes32', 'string'], [salt, '203.0.113.10'])),
      exitIpHash: ethers.keccak256(ethers.solidityPacked(['bytes32', 'string'], [salt, '185.100.86.122'])),
      nymNodeId: 2909,
      flowCount: 4,
      leakCount: 0,
      kAnonymity: 8,
      mptStateRoot: ethers.keccak256(ethers.toUtf8Bytes('bsc-quorum-state-root-' + tag)),
      crossRpcQuorum: 2,
      multiChainCount: 3,
      mptProofVerified: true,
      transcriptHash: ethers.keccak256(ethers.toUtf8Bytes(tag)),
    };
  }

  it('1. Records a valid EIP-712 Nym Mixnet Routing Attestation with sequential nonce & submitter binding', async () => {
    const { registry, domain, auditor, relayer } = await deployFixture();
    const input = await buildValidAttestation(registry, auditor.address, 'live-session-1', relayer.address);
    const sig = await auditor.signTypedData(domain, ATTESTATION_TYPES, input);

    const tx = await registry.connect(relayer).recordRoutingAttestation(input, sig);
    await tx.wait();

    expect(await registry.attestationCount()).to.equal(1n);
    expect(await registry.auditorNonce(auditor.address)).to.equal(1n);
    const recent = await registry.getRecentAttestations(5);
    expect(recent.length).to.equal(1);
    expect(recent[0].auditor).to.equal(auditor.address);
    expect(recent[0].nonce).to.equal(0n);
    expect(recent[0].nymNodeId).to.equal(2909n);
  });

  it('2. [Audit Fix #2] Rejects out-of-order / replayed auditor nonce', async () => {
    const { registry, domain, auditor } = await deployFixture();
    const input = await buildValidAttestation(registry, auditor.address, 'bad-nonce');
    input.nonce = 99n;
    const sig = await auditor.signTypedData(domain, ATTESTATION_TYPES, input);

    await expect(registry.connect(auditor).recordRoutingAttestation(input, sig)).to.be.revertedWithCustomError(
      registry,
      'InvalidNonce'
    );
  });

  it('3. Rejects attestation if clearnet leakCount > 0 (fail-closed zero-leak invariant)', async () => {
    const { registry, domain, auditor } = await deployFixture();
    const input = await buildValidAttestation(registry, auditor.address, 'leaked-session');
    input.leakCount = 1;
    const sig = await auditor.signTypedData(domain, ATTESTATION_TYPES, input);

    await expect(registry.connect(auditor).recordRoutingAttestation(input, sig)).to.be.revertedWithCustomError(
      registry,
      'ClearnetLeakDetected'
    );
  });

  it('4. Rejects identical clearnet & exit IP hash (no mixnet IP masking)', async () => {
    const { registry, domain, auditor } = await deployFixture();
    const input = await buildValidAttestation(registry, auditor.address, 'same-ip');
    input.exitIpHash = input.clearnetIpHash;
    const sig = await auditor.signTypedData(domain, ATTESTATION_TYPES, input);

    await expect(registry.connect(auditor).recordRoutingAttestation(input, sig)).to.be.revertedWithCustomError(
      registry,
      'IdenticalOrZeroIpHash'
    );
  });

  it('5. Rejects forged / mismatched EIP-712 signature from attacker', async () => {
    const { registry, domain, auditor, attacker } = await deployFixture();
    const input = await buildValidAttestation(registry, auditor.address, 'forged-sig');
    const forgedSig = await attacker.signTypedData(domain, ATTESTATION_TYPES, input);

    await expect(registry.connect(auditor).recordRoutingAttestation(input, forgedSig)).to.be.revertedWithCustomError(
      registry,
      'InvalidSignature'
    );
  });

  it('6. Rejects transcriptHash replay even with updated nonce', async () => {
    const { registry, domain, auditor } = await deployFixture();
    const input1 = await buildValidAttestation(registry, auditor.address, 'replay-test');
    const sig1 = await auditor.signTypedData(domain, ATTESTATION_TYPES, input1);
    await registry.connect(auditor).recordRoutingAttestation(input1, sig1);

    const input2 = await buildValidAttestation(registry, auditor.address, 'replay-test');
    const sig2 = await auditor.signTypedData(domain, ATTESTATION_TYPES, input2);
    await expect(registry.connect(auditor).recordRoutingAttestation(input2, sig2)).to.be.revertedWithCustomError(
      registry,
      'TranscriptAlreadyRecorded'
    );
  });

  it('7. Rejects stale or forged challengeBlockHash', async () => {
    const { registry, domain, auditor } = await deployFixture();
    const input = await buildValidAttestation(registry, auditor.address, 'bad-blockhash');
    input.challengeBlockHash = ethers.keccak256(ethers.toUtf8Bytes('fake-block'));
    const sig = await auditor.signTypedData(domain, ATTESTATION_TYPES, input);

    await expect(registry.connect(auditor).recordRoutingAttestation(input, sig)).to.be.revertedWithCustomError(
      registry,
      'ChallengeBlockHashMismatch'
    );
  });

  it('8. Rejects insufficient flow coverage (<3 flows) or k-anonymity (<2)', async () => {
    const { registry, domain, auditor } = await deployFixture();
    const lowFlow = await buildValidAttestation(registry, auditor.address, 'low-flow');
    lowFlow.flowCount = 2;
    const sig1 = await auditor.signTypedData(domain, ATTESTATION_TYPES, lowFlow);
    await expect(registry.connect(auditor).recordRoutingAttestation(lowFlow, sig1)).to.be.revertedWithCustomError(
      registry,
      'InsufficientFlowCoverage'
    );

    const lowK = await buildValidAttestation(registry, auditor.address, 'low-k');
    lowK.kAnonymity = 1;
    const sig2 = await auditor.signTypedData(domain, ATTESTATION_TYPES, lowK);
    await expect(registry.connect(auditor).recordRoutingAttestation(lowK, sig2)).to.be.revertedWithCustomError(
      registry,
      'InsufficientKAnonymity'
    );
  });

  it('9. [Audit Fix #4] Rejects accidental plain BNB transfers to contract (zero trapped funds)', async () => {
    const { registry, addr, deployer } = await deployFixture();
    await expect(
      deployer.sendTransaction({ to: addr, value: ethers.parseEther('0.001') })
    ).to.be.revertedWithCustomError(registry, 'DirectEthNotAccepted');
  });

  it('10. Executes Split-Circuit BNB transfer & emits verifiable session tag', async () => {
    const { registry, deployer, recipient } = await deployFixture();
    const before = await ethers.provider.getBalance(recipient.address);
    const amount = ethers.parseEther('0.001');
    const tag = ethers.keccak256(ethers.toUtf8Bytes('nym-split-circuit-demo'));

    await expect(
      registry.connect(deployer).sendPrivateSplitTransfer(recipient.address, tag, { value: amount })
    ).to.emit(registry, 'SplitCircuitTransferExecuted');

    const after = await ethers.provider.getBalance(recipient.address);
    expect(after - before).to.equal(amount);
    expect(await registry.splitTransferCount()).to.equal(1n);
  });

  it('11. [Red-Team v2.0] Rejects mempool front-running when expectedSubmitter != msg.sender', async () => {
    const { registry, domain, auditor, relayer, attacker } = await deployFixture();
    const input = await buildValidAttestation(registry, auditor.address, 'submitter-bound', relayer.address);
    const sig = await auditor.signTypedData(domain, ATTESTATION_TYPES, input);

    await expect(
      registry.connect(attacker).recordRoutingAttestation(input, sig)
    ).to.be.revertedWithCustomError(registry, 'UnauthorizedSubmitter');

    await registry.connect(relayer).recordRoutingAttestation(input, sig);
    expect(await registry.attestationCount()).to.equal(1n);
  });

  it('12. [Red-Team v2.0] getAttestationsByAuditor() resists global feed eviction griefing', async () => {
    const { registry, domain, auditor, attacker } = await deployFixture();
    const auditorInput = await buildValidAttestation(registry, auditor.address, 'legit-auditor-proof', auditor.address);
    const auditorSig = await auditor.signTypedData(domain, ATTESTATION_TYPES, auditorInput);
    await registry.connect(auditor).recordRoutingAttestation(auditorInput, auditorSig);

    // Attacker spams 3 attestations to try to push auditor out of getRecentAttestations(2)
    for (let i = 0; i < 3; i++) {
      const spam = await buildValidAttestation(registry, attacker.address, `spam-${i}`, attacker.address);
      const spamSig = await attacker.signTypedData(domain, ATTESTATION_TYPES, spam);
      await registry.connect(attacker).recordRoutingAttestation(spam, spamSig);
    }

    const recent2 = await registry.getRecentAttestations(2);
    expect(recent2.every((r: any) => r.auditor === attacker.address)).to.equal(true);

    // Per-auditor query still returns the legitimate auditor's attestation!
    const byAuditor = await registry.getAttestationsByAuditor(auditor.address, 5);
    expect(byAuditor.length).to.equal(1);
    expect(byAuditor[0].auditor).to.equal(auditor.address);
    expect(byAuditor[0].transcriptHash).to.equal(auditorInput.transcriptHash);
  });

  it('13. [Round-2 HIGH-4 KILLED] Cross-auditor transcriptHash mempool front-run CANNOT DoS victim attestation', async () => {
    const { registry, domain, auditor, attacker } = await deployFixture();
    const sharedTag = 'victim-transcript-001';
    const victimInput = await buildValidAttestation(registry, auditor.address, sharedTag, auditor.address);
    const victimSig = await auditor.signTypedData(domain, ATTESTATION_TYPES, victimInput);

    // Attacker sees victimInput.transcriptHash in mempool and submits own attestation with SAME transcriptHash first!
    const atkInput = await buildValidAttestation(registry, attacker.address, sharedTag, attacker.address);
    const atkSig = await attacker.signTypedData(domain, ATTESTATION_TYPES, atkInput);
    await registry.connect(attacker).recordRoutingAttestation(atkInput, atkSig);

    // Victim's legitimate attestation MUST STILL SUCCEED!
    await expect(registry.connect(auditor).recordRoutingAttestation(victimInput, victimSig)).to.emit(
      registry,
      'RoutingAttested'
    );
  });

  it('14. [v3.0 BREAKTHROUGH] Rejects unverified EIP-1186 MPT state proof (mptProofVerified=false or zero stateRoot)', async () => {
    const { registry, domain, auditor } = await deployFixture();
    const noMpt = await buildValidAttestation(registry, auditor.address, 'no-mpt');
    noMpt.mptProofVerified = false;
    const sig1 = await auditor.signTypedData(domain, ATTESTATION_TYPES, noMpt);
    await expect(registry.connect(auditor).recordRoutingAttestation(noMpt, sig1)).to.be.revertedWithCustomError(
      registry,
      'MptProofNotVerified'
    );

    const zeroRoot = await buildValidAttestation(registry, auditor.address, 'zero-root');
    zeroRoot.mptStateRoot = ethers.ZeroHash;
    const sig2 = await auditor.signTypedData(domain, ATTESTATION_TYPES, zeroRoot);
    await expect(registry.connect(auditor).recordRoutingAttestation(zeroRoot, sig2)).to.be.revertedWithCustomError(
      registry,
      'MptProofNotVerified'
    );
  });

  it('15. [v3.0 BREAKTHROUGH] Rejects single-RPC attestation (crossRpcQuorum < 2) or zero multiChainCount', async () => {
    const { registry, domain, auditor } = await deployFixture();
    const lowQ = await buildValidAttestation(registry, auditor.address, 'low-quorum');
    lowQ.crossRpcQuorum = 1;
    const sig1 = await auditor.signTypedData(domain, ATTESTATION_TYPES, lowQ);
    await expect(registry.connect(auditor).recordRoutingAttestation(lowQ, sig1)).to.be.revertedWithCustomError(
      registry,
      'InsufficientRpcQuorum'
    );

    const zeroChain = await buildValidAttestation(registry, auditor.address, 'zero-chain');
    zeroChain.multiChainCount = 0;
    const sig2 = await auditor.signTypedData(domain, ATTESTATION_TYPES, zeroChain);
    await expect(registry.connect(auditor).recordRoutingAttestation(zeroChain, sig2)).to.be.revertedWithCustomError(
      registry,
      'InvalidMultiChainCount'
    );
  });
});
