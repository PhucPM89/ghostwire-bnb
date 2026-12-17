# GhostWire — Nym Mixnet Routing Report (BNB Chain Privacy Hackathon)

- **Generated:** 2026-12-17T08:46:28.304Z
- **SDK:** `@ghostwire/bnb-nym-sdk` v1.3.0 (`@nymproject/mix-fetch@3.1.2`)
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
| **Observed Source IP** | `117.5.146.240` | `185.100.86.112` |
| **IP Changed?** | — | **YES (VERIFIED)** |
| **Multi-Echo Consensus** | 3/3 public echoes | 3/3 public echoes |
| **Live `validator.nymtech.net` Match** | Not a Nym exit node | **VERIFIED — Node #2900 (exit-node.finland-7.nym.cat, FI)** |
| **Nym Exit Ed25519 Key** | — | `9n3DS4w221bxdvgNyiTepkap7byoAwvMoNGCb21LmMML` |
| **Nym Exit IPR Address** | — | `93p2NAdPTGDyUuE2JkdFFGW3dqExRM4da9L1BLXyg1vm.4rmM7S9WCyssMd81ARPzs2YtK5zpUvJw6aZd7FyTmw3b@9n3DS4w221bxdvgNyiTepkap7byoAwvMoNGCb21LmMML` |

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
| BSC Testnet Live Block & Challenge | BSC Testnet (97) | `eth_blockNumber (1536B)` | 199 ms | 2913 ms | +2714 ms (14.6x) | `#148972841` |
| k=8 Epoch-Pinned Anonymous Balance Batch | BSC Testnet (97) | `eth_getBalance (8x · 1536B)` | 424 ms | 1439 ms | +1015 ms (3.4x) | `0.0787 tBNB (1536B)` |
| BSC Mainnet Head Verification | BSC Mainnet (56) | `eth_blockNumber (1536B)` | 194 ms | 10006 ms | +9812 ms (51.6x) | `#139843659` |
| opBNB Mainnet L2 Head Verification | opBNB Mainnet (204) | `eth_blockNumber (1536B)` | 368 ms | 6173 ms | +5805 ms (16.8x) | `#217521020` |
| DNS-over-Mixnet RPC Resolution (mixDNS) | BSC Testnet (97) | `mixDNS (A record)` | 8 ms | 9517 ms | +9509 ms (1189.6x) | `172.66.150.162 / 172.66.146.203` |
| Live BSC newHeads Stream (MixWebSocket) | BSC Testnet (97) | `eth_subscribe("newHeads")` | 217 ms | 2070 ms | +1853 ms (9.5x) | `3 live blocks (#148972887..#148972889)` |

---

## 5. On-Chain BSC Testnet Cryptographic Routing Attestation

- **Registry Contract (BSC Testnet 97):** `0xF1EDf8400391f5D3B6164d020F33BF02e4350f41`
- **Challenge Anchor:** Block `#148970988` (`0xb7ddeb81922a7010605e522c457e17bafe3985fc04def85ce48c22ceac9e3f45`)
- **Attestation TX Hash (Broadcast over Nym Mixnet):** `0x2e0649cc7b3e514db63c12b3177a92d5c53920a7bdc354a582b067078c25bf7d`
- **Canonical Transcript Hash:** `0x22500224d14566560883d0401a945412edc014ee15dfe6253a88333b6efbdecb`
