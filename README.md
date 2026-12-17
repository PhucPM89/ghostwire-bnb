# GhostWire v1.3 — Tri-Transport Smolmix (`mixFetch` + `mixDNS` + `MixWebSocket`), Zero-RPC CSP & k-Anonymous Split-Circuit Nym Mixnet Engine for BNB Chain

Built for **BNB Chain Privacy Hackathon — Track: Nym (Network Privacy for Wallets, Apps and Agents, `$10,000 USD`)**.

> **Live App:** https://ghostwire-bnb.vercel.app
> **Full 4-Part Nym Routing Report (Real Measured Live Data):** [`ROUTING_REPORT.md`](./ROUTING_REPORT.md)
> **BSC Testnet Contract (`GhostWireRegistry v1.1`, Sourcify Exact-Match):** [`0xF1EDf8400391f5D3B6164d020F33BF02e4350f41`](https://testnet.bscscan.com/address/0xF1EDf8400391f5D3B6164d020F33BF02e4350f41) ([Sourcify Exact-Match](https://repo.sourcify.dev/97/0xF1EDf8400391f5D3B6164d020F33BF02e4350f41))

---

## Why GhostWire Exists (First-Principles Network Privacy on BNB Chain)

Wrapping a BSC JSON-RPC URL in `mixFetch()` hides your IP from a single RPC endpoint, **but leaves 3 critical network-metadata failure modes completely unsolved**:

1. **RPC Portfolio Clustering & Repeated-Session Intersection Attacks:** Querying `eth_getBalance(A)` naked—or even with naive random decoys—lets a hostile BSC RPC provider isolate your real wallet in just 2 wallet refreshes (`Batch_1 ∩ Batch_2 = {A}`).
   - **GhostWire Solution:** **Persistent Epoch-Pinned `k`-Anonymous Decoy Rings** (`keccak256(localSalt || epochId || target)`, persisted in browser `localStorage` per epoch) emitted in fresh unbiased Fisher-Yates order with **1536B Constant-Envelope payload padding** (`log2(k)` entropy preserved across infinite refreshes, zero HTTP size side-channel between single calls and `k=8` batches) + **Split-Circuit Execution** (`Read Pool A: publicnode.com` ≠ `Air-Gapped Offline Signing` ≠ `Poisson-Delayed Broadcast Pool B: drpc.org`).
2. **Browser Side-Channel Clearnet Leaks & Trojan Gateway Spoofing:** Patching only `window.fetch` leaves `XMLHttpRequest`, `WebSocket`, `navigator.sendBeacon`, `EventSource`, `RTCPeerConnection` (WebRTC STUN IP leak!), and Trojan `:9001` WebSocket endpoints open to silent clearnet exfiltration.
   - **GhostWire Solution:** **Zero-RPC Fail-Closed Browser CSP** (`connect-src 'self' https://validator.nymtech.net wss: blob: data:` — zero clearnet BSC RPC hosts permitted!) + **7-Vector Fail-Closed Browser Egress Firewall** (kept ARMED before, during & after `setupMixTunnel()`) + live **Nym Entry Gateway Host Sync** from `validator.nymtech.net` (`905` active Nym nodes / `1,717` verified hosts) + **Node.js `diagnostics_channel` (`net.client.socket`) Kernel Socket Auditor** (`0` unauthorized post-bootstrap sockets!).
3. **HTTP-Only `mixFetch` Blind Spots (ISP DNS Leakage & Blocked Real-Time Subscriptions):** HTTP-only RPC proxies still leak DNS queries to the user's ISP/router and cannot stream real-time BSC `eth_subscribe("newHeads")` over the mixnet.
   - **GhostWire Solution:** **Full Tri-Transport Smolmix Stack** (`@nymproject/mix-fetch@3.1.2` + `@nymproject/mix-dns@0.3.7` + `@nymproject/mix-websocket@0.3.7`) sharing ONE Zero-RPC CSP browser worker — resolving BSC RPC hostnames over Nym (`mixDNS`), streaming live BSC `newHeads` blocks over 5-hop Sphinx (`MixWebSocket`), while clearnet `new WebSocket('wss://bsc-testnet-rpc.publicnode.com')` is **HARD-BLOCKED** by our 7-Vector Firewall!
4. **Unverifiable "Trust-Me-Bro" Routing Screenshots:** Self-reported IP screenshots prove nothing.
   - **GhostWire Solution:** **3-Service Unowned Multi-Echo Consensus** (`api4.ipify.org`, `ipv4.icanhazip.com`, `checkip.amazonaws.com`) cross-matched live against `validator.nymtech.net/api/v1/nym-nodes/described` (`Node #2836`, `FR`, `Ed25519: FEhajMjkg12Jn1cxPFxsa5eCqVXEW9ig6Gsg3Hs8ExTp`), anchored to a fresh BSC `blockhash` (`<= 256` blocks) and recorded on-chain via **EIP-712 `GhostWireRegistry.sol`** broadcast over the 5-hop Nym Mixnet!

---

## Verified Live BSC Testnet & Nym Mixnet Proof Trail

| Artifact | Live Proof / Hash |
|---|---|
| **Clearnet IP vs Nym 5-Hop Exit IP (3/3 Echoes)** | `117.5.146.238` → **`193.70.87.192`** (**Verified Nym Node `#2836` (`FR`)**) |
| **Post-Bootstrap Unauthorized Clearnet Sockets** | **`0`** (verified via Node.js `diagnostics_channel` `net.client.socket`) |
| **`GhostWireRegistry v1.1` (Sourcify Exact-Match)** | [`0xF1EDf8400391f5D3B6164d020F33BF02e4350f41`](https://testnet.bscscan.com/address/0xF1EDf8400391f5D3B6164d020F33BF02e4350f41) |
| **EIP-712 Routing Attestation TX (Broadcast via Nym → Pool B)** | [`0x22cae52c04ea518c93b790ce6413033db19897f01521fe75ff7f385297f8b12e`](https://testnet.bscscan.com/tx/0x22cae52c04ea518c93b790ce6413033db19897f01521fe75ff7f385297f8b12e) (`status: 1`, block `#148888858`) |
| **Split-Circuit Private BNB Transfer TX (Broadcast via Nym → Pool B)** | [`0x91cc563fecfe2b629b035fbcf991b4f88ae5eb86aefbacdfa0ffe48c79006d6d`](https://testnet.bscscan.com/tx/0x91cc563fecfe2b629b035fbcf991b4f88ae5eb86aefbacdfa0ffe48c79006d6d) (`status: 1`, `872 ms`) |
| **Pre-Deploy Security Audit** | **5 real vulnerabilities patched** (`HIGH-1` Trojan Gateway Spoof, `HIGH-2` EIP-712 Nonce Binding, `MED-3` Exact Origin/Path Lock, `MED-4` Fork-Safe Domain Separator & `receive()` Guard, `MED-5` Salt/Unbiased Shuffle) — **10/10 Hardhat + 3/3 SDK tests PASS** |

---

## Quick Start & Independent Zero-Key Judge Verification

```bash
# 1. Run SDK 7-vector firewall & k-anonymous intersection tests
npm run test:sdk

# 2. Run 10/10 adversarial Hardhat tests for GhostWireRegistry v1.1
npm run test:contracts

# 3. Independently verify live 5-hop Nym Sphinx Mixnet routing + 0 clearnet sockets (ZERO private key needed!)
npm install
npm run verify:nym
```

## Drop-In BNB Stack `ethers v6` SDK Usage

```ts
import { createGhostWireProvider } from '@ghostwire/bnb-nym-sdk';

const gw = createGhostWireProvider({ chain: 'bsc-testnet', kAnonymity: 8 });
await gw.connectMixnet(); // Boots 5-hop Nym Sphinx Mixnet (smolmix-wasm)

// k=8 Epoch-Pinned Anonymous Balance Read (256B padded -> Read Pool A)
const { balanceWei, ring } = await gw.getKAnonymousBalance('0x...');

// Air-gapped offline signing + Poisson jitter -> Disjoint Broadcast Pool B
const res = await gw.sendSplitCircuitTransaction(offlineSigner, { to: '0x...', value: 500000000000000n });
```
