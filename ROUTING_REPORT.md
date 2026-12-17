# GhostWire — Nym Mixnet Routing Report (BNB Chain Privacy Hackathon)

- **Generated:** 2026-12-17T15:17:40.286Z
- **SDK:** `@ghostwire/bnb-nym-sdk` v2.0.0 (`@nymproject/mix-fetch@3.1.2`)
- **Runtime:** Node.js v24.22.3 + @nymproject/mix-fetch@3.1.2 + mix-dns@0.3.7 + mix-websocket@0.3.7

---

## 1. Outbound Network-Flow Coverage & Documented Clearnet Exceptions

| Flow | Destination | Transport | Purpose | Clearnet Exception Justification |
|---|---|---|---|---|
| Nym Topology Discovery (Bootstrap) | `https://validator.nymtech.net/api/v1/*` | **CLEARNET_DOCUMENTED_EXCEPTION** | Fetch active Sphinx mixnodes & IPR exit directory for smolmix-wasm bootstrap | Documented Nym bootstrap exception #1 (per nym.com/docs/developers/routing-report) |
| Nym Entry Gateway Ingress Socket | `wss://<verified-nym-entry-gateway>:9001/` | **CLEARNET_DOCUMENTED_EXCEPTION** | Encrypted Sphinx packet ingress into 5-hop Nym Mixnet | Documented Nym bootstrap exception #2 (strictly pinned to live directory hosts) |
| Multi-Echo Exit IP Audit | `api4.ipify.org / ipv4.icanhazip.com / checkip.amazonaws.com` | **NYM_MIXNET_5HOP** | Independent 3-service IPv4 exit IP verification | None (100% over 5-hop Nym Sphinx Mixnet) |
| BSC Testnet Read Pool A (k=8 Decoy Ring) | `https://bsc-testnet-rpc.publicnode.com` | **NYM_MIXNET_5HOP** | k-Anonymous eth_getBalance, eth_blockNumber, challenge & nonce reads | None (100% over 5-hop Nym Sphinx Mixnet) |
| BSC Testnet Broadcast Pool B (Split-Circuit TX) | `https://bsc-testnet.drpc.org` | **NYM_MIXNET_5HOP** | Poisson-delayed raw signed EIP-712 attestation & BNB transfer broadcast | None (100% over 5-hop Nym Sphinx Mixnet, disjoint from Read Pool A) |
| BSC Mainnet (56) & opBNB (204) RPC | `https://bsc-rpc.publicnode.com & https://opbnb-mainnet-rpc.bnbchain.org` | **NYM_MIXNET_5HOP** | Multi-network BNB Stack verification via mixGetUrl | None (100% over 5-hop Nym Sphinx Mixnet) |
| DNS-over-Mixnet (@nymproject/mix-dns) | `bsc-testnet-rpc.publicnode.com & bsc-testnet.drpc.org` | **NYM_MIXNET_5HOP** | Resolve BNB RPC hostnames inside 5-hop mixnet (zero ISP DNS leakage) | None (100% over 5-hop Nym Sphinx Mixnet) |
| Real-Time BSC newHeads (@nymproject/mix-websocket) | `wss://bsc-testnet-rpc.publicnode.com` | **NYM_MIXNET_5HOP** | Stream live eth_subscribe("newHeads") block headers while clearnet WS is blocked | None (100% over 5-hop Nym Sphinx Mixnet) |

---

## 2. Source-IP Comparison & Live Nym Validator Directory Proof

| Metric | Clearnet Baseline | Over Nym 5-Hop Sphinx Mixnet |
|---|---|---|
| **Observed Source IP** | `117.5.x.x (redacted)` | `185.100.86.130` |
| **IP Changed?** | — | **YES (VERIFIED)** |
| **Multi-Echo Consensus** | 3/3 public echoes | 3/3 public echoes |
| **Live `validator.nymtech.net` Match** | Not a Nym exit node | **VERIFIED — Node #2918 (exit-node.finland-25.nym.cat, FI)** |
| **Nym Exit Ed25519 Key** | — | `BnNqfKM2KXC85jpf8xdzZtyjLFc7ixFq2S4b2wF3r4Yg` |
| **Nym Exit IPR Address** | — | `2WPW1QK1gcrLYedcEHBS73UVQ9dCMtHzwcsTN4xyzqs8.DK4GKLSgdWLZ62Z3KmacQPwczHFD8Hx9Gmpiu2sYvTp9@BnNqfKM2KXC85jpf8xdzZtyjLFc7ixFq2S4b2wF3r4Yg` |

---

## 3. Accidental Routing Bypass Prevention & Leak Verification

- **Enforcement Mechanism:** 7-Vector Fail-Closed Browser Egress Firewall + Node.js diagnostics_channel (net.client.socket)
- **Post-Bootstrap Unauthorized Clearnet Sockets:** **`0`**
- **Fail-Closed Bypass Verdict:** **PASS (0 LEAKS)**
- **RPC Intersection-Attack Defense (Epoch-Pinned k-Anon Ring, k=8 across 10 refreshes):**
  - Naive random decoys intersection size: **1** (COMPROMISED -> 0 bits entropy)
  - GhostWire Epoch-Pinned Ring intersection size: **8** (**3 bits entropy preserved**)

---

## 4. Real BNB Chain Flow Latency Comparison (Clearnet vs Nym 5-Hop Sphinx Mixnet)

| Flow | Network | RPC Method | Clearnet Latency | Nym Mixnet Latency | Overhead | Verified Live Result |
|---|---|---|---:|---:|---:|---|
| BSC Testnet Live Block & Challenge | BSC Testnet (97) | `eth_blockNumber (2048B)` | 189 ms | 3498 ms | +3309 ms (18.5x) | `#149024509` |
| k=8 Epoch-Pinned Anonymous Balance Batch | BSC Testnet (97) | `eth_getBalance (8x · 2048B)` | 345 ms | 1416 ms | +1071 ms (4.1x) | `0.1602 tBNB (2048B)` |
| BSC Mainnet Head Verification | BSC Mainnet (56) | `eth_blockNumber (2048B)` | 206 ms | 7634 ms | +7428 ms (37.1x) | `#139895719` |
| opBNB Mainnet L2 Head Verification | opBNB Mainnet (204) | `eth_blockNumber (2048B)` | 393 ms | 9876 ms | +9483 ms (25.1x) | `#217614798` |
| DNS-over-Mixnet RPC Resolution (mixDNS) | BSC Testnet (97) | `mixDNS (A record)` | 7 ms | 10460 ms | +10453 ms (1494.3x) | `104.20.24.117 / 104.20.46.180` |
| Live BSC newHeads Stream (MixWebSocket) | BSC Testnet (97) | `eth_subscribe("newHeads")` | 214 ms | 2229 ms | +2015 ms (10.4x) | `3 live blocks (#149024559..#149024561)` |

---

## 5. On-Chain BSC Testnet Cryptographic Routing Attestation

- **Registry Contract (BSC Testnet 97):** `0xc76F3D088f6De86eC0E565E4e290E134a17173D2`
- **Challenge Anchor:** Block `#149024565` (`0x8a08684ddfec6422ef81a12e3d5cdc982c64dd33a23f616422e9e4d8c4f625fd`)
- **Attestation TX Hash (Broadcast over Nym Mixnet):** `0x7e6c4076d4e397454e2eb6c0fdbcf5a74003ba7dfcd5ae2279b21f7baf60eebb`
- **Canonical Transcript Hash:** `0x6405997b60492e6e96fd4256c359d01a10ce309daf49088f7da7407ed5f86c7d`
