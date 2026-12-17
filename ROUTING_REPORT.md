# GhostWire — Nym Mixnet Routing Report (BNB Chain Privacy Hackathon)

- **Generated:** 2026-12-17T16:05:29.123Z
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
| **Observed Source IP** | `117.5.x.x (redacted)` | `38.45.82.84` |
| **IP Changed?** | — | **YES (VERIFIED)** |
| **Multi-Echo Consensus** | 3/3 public echoes | 3/3 public echoes |
| **Live `validator.nymtech.net` Match** | Not a Nym exit node | **VERIFIED — Node #3509 (mlada.onchainaustria.at, CZ)** |
| **Nym Exit Ed25519 Key** | — | `CpwzfqW5CUX18SRj3wKcK8dDgTMyEpKW1JPVxBwU4MUT` |
| **Nym Exit IPR Address** | — | `2Wh6oxQrW1KYvSPoocnJ6p1UyXB5ZNtxq55DgcCduRWb.F68tctVqEzgYtbp9kbMbjhscXg1FKGbEZfTznaaMyLdw@CpwzfqW5CUX18SRj3wKcK8dDgTMyEpKW1JPVxBwU4MUT` |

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
| BSC Testnet Live Block & Challenge | BSC Testnet (97) | `eth_blockNumber (2048B)` | 233 ms | 2827 ms | +2594 ms (12.1x) | `#149030826` |
| k=8 Epoch-Pinned Anonymous Balance Batch | BSC Testnet (97) | `eth_getBalance (8x · 2048B)` | 329 ms | 1382 ms | +1053 ms (4.2x) | `0.1416 tBNB (2048B)` |
| BSC Mainnet Head Verification | BSC Mainnet (56) | `eth_blockNumber (2048B)` | 191 ms | 6333 ms | +6142 ms (33.2x) | `#139902079` |
| opBNB Mainnet L2 Head Verification | opBNB Mainnet (204) | `eth_blockNumber (2048B)` | 397 ms | 8063 ms | +7666 ms (20.3x) | `#217626243` |
| DNS-over-Mixnet RPC Resolution (mixDNS) | BSC Testnet (97) | `mixDNS (A record)` | 7 ms | 11637 ms | +11630 ms (1662.4x) | `172.66.150.162 / 172.66.146.203` |
| Live BSC newHeads Stream (MixWebSocket) | BSC Testnet (97) | `eth_subscribe("newHeads")` | 241 ms | 2134 ms | +1893 ms (8.8x) | `3 live blocks (#149030903..#149030905)` |

---

## 5. On-Chain BSC Testnet Cryptographic Routing Attestation

- **Registry Contract (BSC Testnet 97):** `0x1286020f74074f3265293cBe86e6d0A6B62f6115`
- **Challenge Anchor:** Block `#149030907` (`0x62dc1010dcb229cc8b2b3a62aa51c69a829d350da460df3f730b5e1a95d7d07e`)
- **Attestation TX Hash (Broadcast over Nym Mixnet):** `0xc18abaf22789b8f67d9fdc88626f9c00c66f84db5c4afa04f272c99873989fd6`
- **Canonical Transcript Hash:** `0xb3f839e6ea1aeb91c40160c9374013de84265e119f0f4c04d43eb3257193f8e2`
