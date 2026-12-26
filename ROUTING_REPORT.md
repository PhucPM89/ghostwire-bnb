# GhostWire — Nym Mixnet Routing Report (BNB Chain Privacy Hackathon)

- **Generated:** 2026-12-26T10:08:33.465Z
- **SDK:** `@ghostwire/bnb-nym-sdk` v4.0.0 (`@nymproject/mix-fetch@3.1.2`)
- **Runtime:** Node.js v24.22.3 + @nymproject/mix-fetch@3.1.2 + mix-dns@0.3.7 + mix-websocket@0.3.7

---

## 1. Outbound Network-Flow Coverage & Documented Clearnet Exceptions

| Flow | Destination | Transport | Purpose | Clearnet Exception Justification |
|---|---|---|---|---|
| Nym Topology Discovery (Bootstrap) | `https://validator.nymtech.net/api/v1/*` | **CLEARNET_DOCUMENTED_EXCEPTION** | Fetch active Sphinx mixnodes & IPR exit directory for smolmix-wasm bootstrap | Documented Nym bootstrap exception #1 (per nym.com/docs/developers/routing-report) |
| Nym Entry Gateway Ingress Socket | `wss://<verified-nym-entry-gateway>:9001/` | **CLEARNET_DOCUMENTED_EXCEPTION** | Encrypted Sphinx packet ingress into 5-hop Nym Mixnet | Documented Nym bootstrap exception #2 (strictly pinned to live directory hosts) |
| Multi-Echo Exit IP Audit | `api4.ipify.org / ipv4.icanhazip.com / checkip.amazonaws.com` | **NYM_MIXNET_5HOP** | Independent 3-service IPv4 exit IP verification | None (100% over 5-hop Nym Sphinx Mixnet) |
| BSC Testnet Read Pool A (k=8 Decoy Ring) | `https://bsc-testnet-rpc.publicnode.com` | **NYM_MIXNET_5HOP** | k-Anonymous eth_getBalance, eth_blockNumber, challenge & nonce reads | None (100% over 5-hop Nym Sphinx Mixnet) |
| BSC Testnet Broadcast Pool B (Split-Circuit TX) | `https://data-seed-prebsc-2-s1.bnbchain.org:8545` | **NYM_MIXNET_5HOP** | Poisson-delayed raw signed EIP-712 attestation & BNB transfer broadcast | None (100% over 5-hop Nym Sphinx Mixnet, disjoint from Read Pool A) |
| BSC Mainnet (56) & opBNB (204) RPC | `https://bsc-rpc.publicnode.com & https://opbnb-rpc.publicnode.com` | **NYM_MIXNET_5HOP** | Multi-network BNB Stack verification via mixGetUrl | None (100% over 5-hop Nym Sphinx Mixnet) |
| DNS-over-Mixnet (@nymproject/mix-dns) | `bsc-testnet-rpc.publicnode.com & bsc-testnet.drpc.org` | **NYM_MIXNET_5HOP** | Resolve BNB RPC hostnames inside 5-hop mixnet (zero ISP DNS leakage) | None (100% over 5-hop Nym Sphinx Mixnet) |
| Real-Time BSC newHeads (@nymproject/mix-websocket) | `wss://bsc-testnet-rpc.publicnode.com` | **NYM_MIXNET_5HOP** | Stream live eth_subscribe("newHeads") block headers while clearnet WS is blocked | None (100% over 5-hop Nym Sphinx Mixnet) |

---

## 2. Source-IP Comparison & Live Nym Validator Directory Proof

| Metric | Clearnet Baseline | Over Nym 5-Hop Sphinx Mixnet |
|---|---|---|
| **Observed Source IP** | `117.5.x.x (redacted)` | `81.27.110.207` |
| **IP Changed?** | — | **YES (VERIFIED)** |
| **Multi-Echo Consensus** | 3/3 public echoes | 3/3 public echoes |
| **Live `validator.nymtech.net` Match** | Not a Nym exit node | **VERIFIED — Node #3067 (dk1.oceanus-nym-vpn-exit.ch, DK)** |
| **Nym Exit Ed25519 Key** | — | `2EuLeKmywDnNqELtiovbFxVhPS9U1R3g6imVUnUZje9u` |
| **Nym Exit IPR Address** | — | `9BDDuLQCB2RFFBaxQpE7ig51AtLJ78ZnZB6vH7uiR3DV.8YAm78FDkFnpizEUqCdaPxyUMWLdQDQc8RcVnVWRFQLu@2EuLeKmywDnNqELtiovbFxVhPS9U1R3g6imVUnUZje9u` |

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
| BSC Testnet Live Block & Challenge | BSC Testnet (97) | `eth_blockNumber (2048B)` | 231 ms | 4999 ms | +4768 ms (21.6x) | `#150707949` |
| k=8 Epoch-Pinned Anonymous Balance Batch | BSC Testnet (97) | `eth_getBalance (8x · 2048B)` | 260 ms | 1444 ms | +1184 ms (5.5x) | `0.0783 tBNB (2048B)` |
| BSC Mainnet Head Verification | BSC Mainnet (56) | `eth_blockNumber (2048B)` | 173 ms | 7378 ms | +7205 ms (42.6x) | `#141581629` |
| opBNB Mainnet L2 Head Verification | opBNB Mainnet (204) | `eth_blockNumber (2048B)` | 249 ms | 19002 ms | +18753 ms (76.3x) | `#220650868` |
| DNS-over-Mixnet RPC Resolution (mixDNS) | BSC Testnet (97) | `mixDNS (A record)` | 17 ms | 8909 ms | +8892 ms (524.1x) | `104.20.24.117 / 172.66.146.203` |
| Live BSC newHeads Stream (MixWebSocket) | BSC Testnet (97) | `eth_subscribe("newHeads")` | 218 ms | 2564 ms | +2346 ms (11.8x) | `3 live blocks (#150708101..#150708103)` |
| opBNB Testnet L2 Head Verification | opBNB Testnet (5611) | `eth_blockNumber (2048B)` | 475 ms | 7032 ms | +6557 ms (14.8x) | `#237881312` |
| k=8 EIP-1186 MPT Proof Ring + Cross-RPC Quorum | BSC Testnet (97) | `eth_getProof (8x + quorum)` | 260 ms | 6941 ms | +6681 ms (26.7x) | `VERIFIED depth=8 root=0x2ac266e95c...` |
| ERC-8004 Agent Registry (0x8004...BD9e) over Nym | BSC Testnet (97) | `eth_getCode + name() + symbol()` | 231 ms | 10793 ms | +10562 ms (46.7x) | `AgentIdentity (AGENT) · 130B` |

---

## 5. On-Chain BSC Testnet Cryptographic Routing Attestation

- **Registry Contract (BSC Testnet 97):** `0xA2d16ADa57F94AFB2B0d357c70d08c9b25dc8DC9`
- **Challenge Anchor:** Block `#150708148` (`0x30550adff09739112e5c3b705c5a6aa4c8b5589183781c8652a7cabf517b7fec`)
- **Attestation TX Hash (Broadcast over Nym Mixnet):** `0x152ec6a70dfc301c8202d37239be6e1a003e08e2282aa6b259f98a5bb14088c8`
- **Canonical Transcript Hash:** `0x631a9e13a6e4c9b30f2376a40f1e7bf289fea9fe8e15afe7ec2ff189f351a4b8`
