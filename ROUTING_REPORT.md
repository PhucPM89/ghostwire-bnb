# GhostWire — Nym Mixnet Routing Report (BNB Chain Privacy Hackathon)

- **Generated:** 2026-12-17T08:20:31.914Z
- **SDK:** `@ghostwire/bnb-nym-sdk` v1.2.0 (`@nymproject/mix-fetch@3.1.2`)
- **Runtime:** Node.js v24.22.3 + @nymproject/mix-fetch@3.1.2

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

---

## 2. Source-IP Comparison & Live Nym Validator Directory Proof

| Metric | Clearnet Baseline | Over Nym 5-Hop Sphinx Mixnet |
|---|---|---|
| **Observed Source IP** | `117.5.146.240` | `89.145.161.207` |
| **IP Changed?** | — | **YES (VERIFIED)** |
| **Multi-Echo Consensus** | 3/3 public echoes | 3/3 public echoes |
| **Live `validator.nymtech.net` Match** | Not a Nym exit node | **VERIFIED — Node #2059 (mainnet-gateway1.nymte.ch, DE)** |
| **Nym Exit Ed25519 Key** | — | `Fo4f4SQLdoyoGkFae5TpVhRVoXCF8UiypLVGtGjujVPf` |
| **Nym Exit IPR Address** | — | `FKeited2vFnssG2nZZinSvuxZNspuRmDE2U1cYfSjUbg.Cwg4XX6oaCpxqCGJKSnSkDfCav384TTAKsqZb9ujaKMG@Fo4f4SQLdoyoGkFae5TpVhRVoXCF8UiypLVGtGjujVPf` |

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
| BSC Testnet Live Block & Challenge | BSC Testnet (97) | `eth_blockNumber (1536B)` | 159 ms | 13446 ms | +13287 ms (84.6x) | `#148969361` |
| k=8 Epoch-Pinned Anonymous Balance Batch | BSC Testnet (97) | `eth_getBalance (8x · 1536B)` | 260 ms | 1439 ms | +1179 ms (5.5x) | `0.0788 tBNB (1536B)` |
| BSC Mainnet Head Verification | BSC Mainnet (56) | `eth_blockNumber (1536B)` | 186 ms | 6446 ms | +6260 ms (34.7x) | `#139840166` |
| opBNB Mainnet L2 Head Verification | opBNB Mainnet (204) | `eth_blockNumber (1536B)` | 407 ms | 9880 ms | +9473 ms (24.3x) | `#217514742` |

---

## 5. On-Chain BSC Testnet Cryptographic Routing Attestation

- **Registry Contract (BSC Testnet 97):** `0xF1EDf8400391f5D3B6164d020F33BF02e4350f41`
- **Challenge Anchor:** Block `#148969401` (`0xd50332c5f7f551513fb700c855ef05f3da1ecee1c313c6ed29aa4f3d7c1b06e0`)
- **Attestation TX Hash (Broadcast over Nym Mixnet):** `0x5e528c97e25c9b1d3f68f84ad40ded27b35d6d9f61ac89ed777dcee1642dd791`
- **Canonical Transcript Hash:** `0x52b4a12d7e281760eae0e8e45c01bd538238b483fe8766d44c51f67a7af76a64`
