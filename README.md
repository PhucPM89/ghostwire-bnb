# GhostWire v2.0 — Red-Team Hardened Tri-Transport Smolmix (`mixFetch` + `mixDNS` + `MixWebSocket`), Zero-RPC CSP & k-Anonymous Split-Circuit Nym Mixnet Engine for BNB Chain

Built for **BNB Chain Privacy Hackathon — Track: Nym (Network Privacy for Wallets, Apps and Agents, `$10,000 USD`)**.

> **Live App:** https://ghostwire-bnb.vercel.app
> **Full 4-Part Nym Routing Report (Real Measured Live Data):** [`ROUTING_REPORT.md`](./ROUTING_REPORT.md)
> **BSC Testnet Contract (`GhostWireRegistry v2.0`, Sourcify Exact-Match):** [`0xc76F3D088f6De86eC0E565E4e290E134a17173D2`](https://testnet.bscscan.com/address/0xc76F3D088f6De86eC0E565E4e290E134a17173D2) ([Sourcify Exact-Match](https://repo.sourcify.dev/97/0xc76F3D088f6De86eC0E565E4e290E134a17173D2))

---

## Why GhostWire Exists (First-Principles Network Privacy on BNB Chain)

Wrapping a BSC JSON-RPC URL in `mixFetch()` hides your IP from a single RPC endpoint, **but leaves 4 critical network-metadata failure modes completely unsolved**:

1. **RPC Portfolio Clustering & Repeated-Session Intersection Attacks:** Querying `eth_getBalance(A)` or `eth_getTransactionCount(A)` naked—or even with naive random decoys or contract-heavy pools—lets a hostile BSC RPC provider isolate your real wallet in 1–2 refreshes (`Batch_1 ∩ Batch_2 = {A}` or `eth_getCode != 0x`).
   - **GhostWire Solution:** **Persistent Epoch-Pinned Pure-EOA `k`-Anonymous Decoy Rings** (`24` genuine BSC EOAs, zero system/ERC-20 contracts) covering BOTH `eth_getBalance` AND `eth_getTransactionCount`, emitted in unbiased Fisher-Yates order with **2048B UTF-8 Constant-Envelope payload padding** + **Strictly Disjoint Split-Circuit Execution** (`Read Pool A` ∩ `Broadcast Pool B` = ∅ across all 3 BNB networks, fail-closed constructor check).
2. **Browser Side-Channel Clearnet Leaks, Synchronous Arming Race & TLS Downgrades:** Patching only `window.fetch` or arming asynchronously after a 20s directory fetch leaves `XMLHttpRequest`, plaintext `ws://`, `WebSocket`, `navigator.sendBeacon`, `EventSource`, `RTCPeerConnection` / `webkitRTCPeerConnection`, `WebTransport`, `SharedWorker`, and Trojan `:9001` endpoints open.
   - **GhostWire Solution:** **Zero-RPC Fail-Closed Browser CSP** (no `'unsafe-eval'`, zero clearnet BSC RPC hosts!) + **Synchronously-Armed 9-Vector Fail-Closed Browser Egress Firewall** (`wss://` TLS-only, `forceTls: true`, bonded `declared_role.entry === true` gateways) + **100% Local In-RAM Exit IP Directory Matching** (HTTP 400 privacy guard on `?ip=...` kills Real-IP ↔ Exit-IP backend log correlation!) + **Node.js `diagnostics_channel` (`net.client.socket`) Kernel Socket Auditor** (`0` unauthorized post-bootstrap sockets!).
3. **HTTP-Only `mixFetch` Blind Spots (ISP DNS Leakage & Blocked Real-Time Subscriptions):** HTTP-only RPC proxies still leak DNS queries to the user's ISP/router and cannot stream real-time BSC `eth_subscribe("newHeads")` over the mixnet.
   - **GhostWire Solution:** **Full Tri-Transport Smolmix Stack** (`@nymproject/mix-fetch@3.1.2` + `@nymproject/mix-dns@0.3.7` + `@nymproject/mix-websocket@0.3.7`) sharing ONE Zero-RPC CSP browser worker — resolving BSC RPC hostnames over Nym (`mixDNS`), streaming live BSC `newHeads` blocks over 5-hop Sphinx (`MixWebSocket`), while clearnet `new WebSocket('wss://bsc-testnet-rpc.publicnode.com')` is **HARD-BLOCKED**!
4. **Unverifiable "Trust-Me-Bro" Routing Screenshots & Front-Runnable Attestations:** Self-reported IP screenshots prove nothing, and raw unsalted IPv4 hashes are reversible in `$2^{32}$` brute force.
   - **GhostWire Solution:** **3-Service Unowned Multi-Echo Consensus** cross-matched live against `declared_role.exit_ipr === true` nodes in `validator.nymtech.net` (`Node #2918`, `FI`), committed with **32-byte per-session CSPRNG salted IP hashes**, anchored to a fresh BSC `blockhash` (`<= 256` blocks), bound to `expectedSubmitter` (anti-front-run) + indexed `getAttestationsByAuditor()` (anti-eviction griefing) in **EIP-712 v2 `GhostWireRegistry.sol`**!

---

## Verified Live BSC Testnet & Nym Mixnet Proof Trail

| Artifact | Live Proof / Hash |
|---|---|
| **Clearnet IP vs Nym 5-Hop Exit IP (3/3 Echoes)** | `117.5.x.x (redacted)` → **`185.100.86.130`** (**Verified Nym Exit IPR Node `#2918` (`FI`)**) |
| **Post-Bootstrap Unauthorized Clearnet Sockets** | **`0`** (verified via Node.js `diagnostics_channel` `net.client.socket` while 9-Vector Firewall stayed ARMED) |
| **`GhostWireRegistry v2.0` (Sourcify Exact-Match)** | [`0xc76F3D088f6De86eC0E565E4e290E134a17173D2`](https://testnet.bscscan.com/address/0xc76F3D088f6De86eC0E565E4e290E134a17173D2) |
| **EIP-712 v2 Routing Attestation TX (Broadcast via Nym → Pool B)** | [`0x7e6c4076d4e397454e2eb6c0fdbcf5a74003ba7dfcd5ae2279b21f7baf60eebb`](https://testnet.bscscan.com/tx/0x7e6c4076d4e397454e2eb6c0fdbcf5a74003ba7dfcd5ae2279b21f7baf60eebb) (`status: 1`, block `#149024590`) |
| **Split-Circuit Private BNB Transfer TX (Broadcast via Nym → Pool B)** | [`0x40653122030f5408051fb54cecd547c5428dcfad48e43647ef8a4db6e30397ee`](https://testnet.bscscan.com/tx/0x40653122030f5408051fb54cecd547c5428dcfad48e43647ef8a4db6e30397ee) (`status: 1`, `1967 ms`) |
| **Red-Team v2.0 Security Hardening** | **12/12 Hardhat + 4/4 SDK tests PASS** (Synchronous 9-Vector Firewall, Local RAM Exit Match, Pure-EOA Decoys, Strictly Disjoint Pools, `expectedSubmitter` Anti-Front-Run, `getAttestationsByAuditor` Anti-Griefing, 32-byte Salted IP Commitments, 2048B UTF-8 Padding) |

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
