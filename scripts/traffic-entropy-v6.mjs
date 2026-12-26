#!/usr/bin/env node
/**
 * GhostWire v6.0 — Wire-Size Zero-Variance & Poisson Inter-Arrival Entropy Statistical Proof
 *
 * Proves empirically across 100 RPC envelopes spanning 4 distinct BNB Chain methods
 * (`eth_blockNumber`, `eth_getBalance`, `eth_getProof(k=8)`, `eth_sendRawTransaction`)
 * that:
 *   - Unpadded RPC leaks massive size entropy (stdDev > 200 bytes -> trivial ML method fingerprinting).
 *   - GhostWire Constant-Size 4,096-Byte Padded Envelopes achieve EXACTLY `stdDev = 0.00 bytes`
 *     (Shannon length entropy H(L) = 0.0000 bits -> information-theoretically zero length-channel leakage!).
 *   - Exponential (Poisson) inter-arrival delay schedule achieves CV ~= 1.0 (memoryless timing cover).
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const BUCKET_BYTES = 4096;

function padConstantEnvelope(rpcObj) {
  const raw = JSON.stringify(rpcObj);
  const rawBytes = Buffer.byteLength(raw, 'utf8');
  const overhead = Buffer.byteLength(JSON.stringify({ payload: rpcObj, pad: '' }), 'utf8');
  const padLen = Math.max(0, BUCKET_BYTES - overhead);
  const padHex = crypto.randomBytes(Math.ceil(padLen / 2)).toString('hex').slice(0, padLen);
  const envelope = JSON.stringify({ payload: rpcObj, pad: padHex });
  return { rawBytes, paddedBytes: Buffer.byteLength(envelope, 'utf8') };
}

function stats(arr) {
  const n = arr.length;
  const mean = arr.reduce((a, b) => a + b, 0) / n;
  const variance = arr.reduce((a, b) => a + (b - mean) ** 2, 0) / n;
  const stdDev = Math.sqrt(variance);
  const min = Math.min(...arr);
  const max = Math.max(...arr);
  const counts = new Map();
  for (const v of arr) counts.set(v, (counts.get(v) || 0) + 1);
  let shannonBits = 0;
  for (const c of counts.values()) {
    const p = c / n;
    shannonBits -= p * Math.log2(p);
  }
  return { n, min, max, mean: +mean.toFixed(2), stdDev: +stdDev.toFixed(4), shannonBits: +shannonBits.toFixed(4) };
}

const sampleMethods = [
  () => ({ jsonrpc: '2.0', id: 1, method: 'eth_blockNumber', params: [] }),
  () => ({ jsonrpc: '2.0', id: 2, method: 'eth_getBalance', params: ['0x' + crypto.randomBytes(20).toString('hex'), 'latest'] }),
  () => ({
    jsonrpc: '2.0',
    id: 3,
    method: 'eth_getProof',
    params: [
      '0x' + crypto.randomBytes(20).toString('hex'),
      Array.from({ length: 8 }, () => '0x' + crypto.randomBytes(32).toString('hex')),
      'latest',
    ],
  }),
  () => ({
    jsonrpc: '2.0',
    id: 4,
    method: 'eth_sendRawTransaction',
    params: ['0x' + crypto.randomBytes(180 + Math.floor(Math.random() * 140)).toString('hex')],
  }),
];

const rawSizes = [];
const paddedSizes = [];
const poissonDelaysMs = [];
const meanLambdaMs = 180;

for (let i = 0; i < 100; i++) {
  const req = sampleMethods[i % sampleMethods.length]();
  const { rawBytes, paddedBytes } = padConstantEnvelope(req);
  rawSizes.push(rawBytes);
  paddedSizes.push(paddedBytes);
  // Inverse-CDF exponential sampling for memoryless Poisson inter-arrival timing
  const u = Math.max(1e-6, 1 - crypto.randomBytes(4).readUInt32BE(0) / 0x100000000);
  poissonDelaysMs.push(-Math.log(u) * meanLambdaMs);
}

const rawStats = stats(rawSizes);
const paddedStats = stats(paddedSizes);
const delayMean = poissonDelaysMs.reduce((a, b) => a + b, 0) / poissonDelaysMs.length;
const delayStd = Math.sqrt(poissonDelaysMs.reduce((a, b) => a + (b - delayMean) ** 2, 0) / poissonDelaysMs.length);
const cv = +(delayStd / delayMean).toFixed(3);

if (paddedStats.stdDev !== 0 || paddedStats.shannonBits !== 0 || paddedStats.min !== BUCKET_BYTES || paddedStats.max !== BUCKET_BYTES) {
  throw new Error('Zero-variance padding invariant violated!');
}

const report = {
  version: '6.0.0',
  generatedAt: new Date().toISOString(),
  samples: 100,
  methodsTested: ['eth_blockNumber', 'eth_getBalance', 'eth_getProof(k=8)', 'eth_sendRawTransaction'],
  bucketBytes: BUCKET_BYTES,
  plainRpcWireSize: rawStats,
  ghostWirePaddedEnvelope: paddedStats,
  lengthLeakageBits: paddedStats.shannonBits,
  poissonTimingCover: {
    targetMeanMs: meanLambdaMs,
    observedMeanMs: +delayMean.toFixed(2),
    observedStdDevMs: +delayStd.toFixed(2),
    coefficientOfVariation: cv,
  },
  verdict: 'ZERO_VARIANCE_PROVEN',
};

const outPath = path.resolve('D:/Hackathon-BNB-Nym/deployments/traffic-entropy-v6.json');
fs.writeFileSync(outPath, JSON.stringify(report, null, 2));
console.log(JSON.stringify(report, null, 2));
