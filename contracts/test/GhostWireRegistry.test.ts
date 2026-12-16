import { expect } from 'chai';
import { ethers } from 'hardhat';

const ATTESTATION_TYPES = {
  RoutingAttestation: [
    { name: 'auditor', type: 'address' },
    { name: 'nonce', type: 'uint256' },
    { name: 'challengeBlockNumber', type: 'uint256' },
    { name: 'challengeBlockHash', type: 'bytes32' },
    { name: 'clearnetIpHash', type: 'bytes32' },
    { name: 'exitIpHash', type: 'bytes32' },
    { name: 'nymNodeId', type: 'uint32' },
    { name: 'flowCount', type: 'uint8' },
    { name: 'leakCount', type: 'uint8' },
    { name: 'kAnonymity', type: 'uint8' },
    { name: 'transcriptHash', type: 'bytes32' },
  ],
};

describe('GhostWireRegistry v1.1 — Audit-Hardened Adversarial Security & EIP-712 Tests', () => {
  async function deployFixture() {
    const [deployer, auditor, relayer, recipient, attacker] = await ethers.getSigners();
    const Factory = await ethers.getContractFactory('GhostWireRegistry');
    const registry = await Factory.deploy();
    await registry.waitForDeployment();
    const addr = await registry.getAddress();
    const { chainId } = await ethers.provider.getNetwork();

    const domain = {
      name: 'GhostWireRegistry',
      version: '1',
      chainId,
      verifyingContract: addr,
    };

    return { registry, addr, domain, deployer, auditor, relayer, recipient, attacker };
  }

  async function buildValidAttestation(registry: any, auditorAddr: string, tag = 'session-1') {
    const [challengeBlockNumber, challengeBlockHash] = await registry.getLiveChallenge();
    const nonce = await registry.auditorNonce(auditorAddr);
    return {
      auditor: auditorAddr,
      nonce,
      challengeBlockNumber,
      challengeBlockHash,
      clearnetIpHash: ethers.keccak256(ethers.toUtf8Bytes('117.5.146.238')),
      exitIpHash: ethers.keccak256(ethers.toUtf8Bytes('185.100.86.122')),
      nymNodeId: 2909,
      flowCount: 4,
      leakCount: 0,
      kAnonymity: 8,
      transcriptHash: ethers.keccak256(ethers.toUtf8Bytes(tag)),
    };
  }

  it('1. Records a valid EIP-712 Nym Mixnet Routing Attestation with sequential nonce binding', async () => {
    const { registry, domain, auditor, relayer } = await deployFixture();
    const input = await buildValidAttestation(registry, auditor.address, 'live-session-1');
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

    await expect(registry.recordRoutingAttestation(input, sig)).to.be.revertedWithCustomError(
      registry,
      'InvalidNonce'
    );
  });

  it('3. Rejects attestation if clearnet leakCount > 0 (fail-closed zero-leak invariant)', async () => {
    const { registry, domain, auditor } = await deployFixture();
    const input = await buildValidAttestation(registry, auditor.address, 'leaked-session');
    input.leakCount = 1;
    const sig = await auditor.signTypedData(domain, ATTESTATION_TYPES, input);

    await expect(registry.recordRoutingAttestation(input, sig)).to.be.revertedWithCustomError(
      registry,
      'ClearnetLeakDetected'
    );
  });

  it('4. Rejects identical clearnet & exit IP hash (no mixnet IP masking)', async () => {
    const { registry, domain, auditor } = await deployFixture();
    const input = await buildValidAttestation(registry, auditor.address, 'same-ip');
    input.exitIpHash = input.clearnetIpHash;
    const sig = await auditor.signTypedData(domain, ATTESTATION_TYPES, input);

    await expect(registry.recordRoutingAttestation(input, sig)).to.be.revertedWithCustomError(
      registry,
      'IdenticalOrZeroIpHash'
    );
  });

  it('5. Rejects forged / mismatched EIP-712 signature from attacker', async () => {
    const { registry, domain, auditor, attacker } = await deployFixture();
    const input = await buildValidAttestation(registry, auditor.address, 'forged-sig');
    const forgedSig = await attacker.signTypedData(domain, ATTESTATION_TYPES, input);

    await expect(registry.recordRoutingAttestation(input, forgedSig)).to.be.revertedWithCustomError(
      registry,
      'InvalidSignature'
    );
  });

  it('6. Rejects transcriptHash replay even with updated nonce', async () => {
    const { registry, domain, auditor } = await deployFixture();
    const input1 = await buildValidAttestation(registry, auditor.address, 'replay-test');
    const sig1 = await auditor.signTypedData(domain, ATTESTATION_TYPES, input1);
    await registry.recordRoutingAttestation(input1, sig1);

    const input2 = await buildValidAttestation(registry, auditor.address, 'replay-test');
    const sig2 = await auditor.signTypedData(domain, ATTESTATION_TYPES, input2);
    await expect(registry.recordRoutingAttestation(input2, sig2)).to.be.revertedWithCustomError(
      registry,
      'TranscriptAlreadyRecorded'
    );
  });

  it('7. Rejects stale or forged challengeBlockHash', async () => {
    const { registry, domain, auditor } = await deployFixture();
    const input = await buildValidAttestation(registry, auditor.address, 'bad-blockhash');
    input.challengeBlockHash = ethers.keccak256(ethers.toUtf8Bytes('fake-block'));
    const sig = await auditor.signTypedData(domain, ATTESTATION_TYPES, input);

    await expect(registry.recordRoutingAttestation(input, sig)).to.be.revertedWithCustomError(
      registry,
      'ChallengeBlockHashMismatch'
    );
  });

  it('8. Rejects insufficient flow coverage (<3 flows) or k-anonymity (<2)', async () => {
    const { registry, domain, auditor } = await deployFixture();
    const lowFlow = await buildValidAttestation(registry, auditor.address, 'low-flow');
    lowFlow.flowCount = 2;
    const sig1 = await auditor.signTypedData(domain, ATTESTATION_TYPES, lowFlow);
    await expect(registry.recordRoutingAttestation(lowFlow, sig1)).to.be.revertedWithCustomError(
      registry,
      'InsufficientFlowCoverage'
    );

    const lowK = await buildValidAttestation(registry, auditor.address, 'low-k');
    lowK.kAnonymity = 1;
    const sig2 = await auditor.signTypedData(domain, ATTESTATION_TYPES, lowK);
    await expect(registry.recordRoutingAttestation(lowK, sig2)).to.be.revertedWithCustomError(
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
});
