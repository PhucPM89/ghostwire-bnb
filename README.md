# GhostWire v2.4 — Red-Team Hardened Tri-Transport Smolmix (`mixFetch` + `mixDNS` + `MixWebSocket`), Zero-RPC CSP & k-Anonymous Split-Circuit Nym Mixnet Engine for BNB Chain

Built for **BNB Chain Privacy Hackathon — Track: Nym (Network Privacy for Wallets, Apps and Agents, `$10,000 USD`)**.

> **Live App:** https://ghostwire-bnb.vercel.app
- **YouTube Live Demo (GhostWire v2.4 Demo (1080p, 2m52s)):** https://youtu.be/2Ex5wI24UBI
> **Full 4-Part Nym Routing Report (Real Measured Live Data):** [`ROUTING_REPORT.md`](./ROUTING_REPORT.md)
> **BSC Testnet Contract (`GhostWireRegistry v2.1`, Sourcify Exact-Match):** [`0x1286020f74074f3265293cBe86e6d0A6B62f6115`](https://testnet.bscscan.com/address/0x1286020f74074f3265293cBe86e6d0A6B62f6115) ([Sourcify Exact-Match](https://repo.sourcify.dev/97/0x1286020f74074f3265293cBe86e6d0A6B62f6115))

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
   - **GhostWire Solution:** **3-Service Unowned Multi-Echo Consensus** cross-matched live against `declared_role.exit_ipr === true` nodes in `validator.nymtech.net` (`Node #3509`, `CZ`), committed with **32-byte per-session CSPRNG salted IP hashes**, anchored to a fresh BSC `blockhash` (`<= 256` blocks), bound to `expectedSubmitter` + per-auditor replay mapping (`auditorTranscriptUsed[auditor][transcriptHash]`) + indexed `getAttestationsByAuditor()` (anti-eviction griefing) in **EIP-712 v2 `GhostWireRegistry.sol`**!

---

## Verified Live BSC Testnet & Nym Mixnet Proof Trail

| Artifact | Live Proof / Hash |
|---|---|
| **Clearnet IP vs Nym 5-Hop Exit IP (3/3 Echoes)** | `117.5.x.x (redacted)` → **`38.45.82.84`** (**Verified Nym Exit IPR Node `#3509` (`CZ`, `mlada.onchainaustria.at`)**) |
| **Post-Bootstrap Unauthorized Clearnet Sockets** | **`0`** (verified via Node.js `diagnostics_channel` `net.client.socket` while 9-Vector Firewall stayed ARMED) |
| **`GhostWireRegistry v2.1` (Sourcify Exact-Match)** | [`0x1286020f74074f3265293cBe86e6d0A6B62f6115`](https://testnet.bscscan.com/address/0x1286020f74074f3265293cBe86e6d0A6B62f6115) |
| **EIP-712 v2 Routing Attestation TX (Broadcast via Nym → Pool B)** | [`0xc18abaf22789b8f67d9fdc88626f9c00c66f84db5c4afa04f272c99873989fd6`](https://testnet.bscscan.com/tx/0xc18abaf22789b8f67d9fdc88626f9c00c66f84db5c4afa04f272c99873989fd6) (`status: 1`, block `#149030940`) |
| **Split-Circuit Private BNB Transfer TX (Broadcast via Nym → Pool B)** | [`0xf32fced53fa4d1215626603ac9d688723721bc00b6b0ca0b806c92d32d335247`](https://testnet.bscscan.com/tx/0xf32fced53fa4d1215626603ac9d688723721bc00b6b0ca0b806c92d32d335247) (`status: 1`, `1853 ms`) |
| **Red-Team v2.4 Security Hardening** | **20/20 Automated Tests PASS (13/13 Hardhat + 7/7 SDK)** (Synchronous 9-Vector Firewall + native `Request.prototype.url` getter + `Navigator.prototype.sendBeacon` + `Document.prototype.createElement/createElementNS('iframe')` & `SharedWorker` lockdown, Local RAM Exit Match, Epoch-Invariant ISO-8601 Week Historical EOA Harvesting persisted per `epochId` on Read Pool A, forced `redirect: 'error'` across all mixnet & firewall fetches, IPv4-mapped IPv6 `::ffff:` directory filtering, Strictly Disjoint Pools, Per-Auditor Replay Protection, `expectedSubmitter` Anti-Front-Run, `getAttestationsByAuditor`, 32-byte Salted IP Commitments, 2048B UTF-8 Padding, cached `no-store` clearnet comparator) |

---

## Quick Start & Independent Zero-Key Judge Verification

```bash
# 1. Run SDK 9-vector firewall & k-anonymous intersection tests
npm run test:sdk

# 2. Run 13/13 adversarial Hardhat tests for GhostWireRegistry v2.1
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

// k=8 Epoch-Pinned Anonymous Balance Read (2048B constant envelope -> Read Pool A)
const { balanceWei, ring } = await gw.getKAnonymousBalance('0x...');

// Air-gapped offline signing + Poisson jitter -> Disjoint Broadcast Pool B
const res = await gw.sendSplitCircuitTransaction(offlineSigner, { to: '0x...', value: 500000000000000n });
```
