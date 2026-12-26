# GhostWire v3.0 — Zero-Trust k-Anonymous EIP-1186 MPT + Nym Mixnet Engine & BNB AI Agent MCP Server

> **Hide the route through 5 Sphinx hops. Prove the state against `stateRoot` inside a `k`-anonymous decoy ring. Trust neither the network nor the RPC.**
> *The only Nym privacy stack on BNB Chain uniting Tri-Transport Smolmix (`mixFetch` + `mixDNS` + `MixWebSocket`), 9-Vector Fail-Closed Egress Firewall, `k`-Anonymous EIP-1186 Merkle-Patricia Trie Verification + Disjoint Cross-RPC Header Quorum, and a Fail-Closed BNB AI Agent MCP Server across BSC & opBNB.*

**Track:** Nym — Network Privacy for Wallets, Apps and Agents (`BNB Privacy Hackathon` · `72` submitted entries)
**Live App:** [https://ghostwire-bnb.vercel.app](https://ghostwire-bnb.vercel.app)
**Network:** BNB Smart Chain Testnet (`97`), BSC Mainnet (`56`), opBNB Testnet (`5611`), opBNB Mainnet (`204`)

---

## 1. First-Principles Breakthroughs (Why 0/72 Nym Rivals Match GhostWire v3.0)

Across all **72** Nym track submissions, privacy-RPC tools suffer a fatal split: IP-hiding wallets (`Nymlane`, `Muffle`, `MixGuard`) blindly trust RPC JSON responses (letting a rogue RPC or compromised Nym exit spoof fake balances/nonces), while response-verifying tools (`VeilVerify`) call `eth_getProof(realAddress)` alone (instantly doxxing the user's exact address and destroying decoy-ring privacy!). **GhostWire v3.0** solves all three pillars — **Wallets, Apps, AND AI Agents**:

1. **`k`-Anonymous EIP-1186 Merkle-Patricia State-Proof Ring + Disjoint Cross-RPC Header Quorum (`mpt-verifier.ts`):**
   - Atomically batches `[eth_getBlockByNumber("latest"), eth_getProof(addr_0..k-1, [], "latest")]` across **all `k` EOAs** in the Epoch-Pinned Decoy Ring (2048B constant-envelope padding) over Nym 5-hop mixnet to **Read/Proof Pool A** (`publicnode.com` / `opbnb-testnet-rpc.bnbchain.org`).
   - Independently fetches `eth_getBlockByNumber(blockNum, false)` from **Disjoint Verification Pool B** (`bnbchain.org` seeds) over a separate Nym circuit and enforces strict `blockHash_A == blockHash_B && stateRoot_A == stateRoot_B`.
   - Walks the **Yellow Paper Appendix C/D Keccak-256 RLP Merkle-Patricia Trie** client-side — hard-failing on even a **+1 wei balance spoof**, **+1 nonce spoof**, **malformed HP compact prefix**, or **empty-account `codeHash` forgery**, while preserving full $\log_2(k)$ bits of address entropy!
2. **Fail-Closed Nym-Routed BNB AI Agent MCP Server (`packages/ghostwire-mcp`):**
   - Real Model Context Protocol (`MCP 2024-11-05` JSON-RPC 2.0 over stdio) server for Claude, Cursor, Antigravity, and OpenClaw AI agents across **4 BNB Stack chains** (`bsc-testnet`, `bsc-mainnet`, `opbnb-testnet`, `opbnb-mainnet`) locked behind the 9-Vector Fail-Closed Egress Firewall.
3. **GhostWireRegistry v3.0 (EIP-712 Version 3 On-Chain Proof Anchoring):**
   - On-chain attestation contract enforcing `mptProofVerified == true`, non-zero `mptStateRoot`, `crossRpcQuorum >= 2`, `multiChainCount >= 1`, `leakCount == 0`, `clearnetIpHash != exitIpHash`, `flowCount >= 3`, `kAnonymity >= 2`, 256-block BSC `blockhash` anchor, and `expectedSubmitter` anti-frontrun binding.
4. **Complete 4-Part Nym Routing Report + Tri-Transport Smolmix (`mixFetch` + `mixDNS` + `MixWebSocket`):**
   - Zero-RPC browser CSP, 9-Vector Egress Firewall (blocking `fetch`, `XHR`, `WebSocket`, `sendBeacon`, `EventSource`, `WebRTC`, `WebTransport`, `Worker`, `Request.url` prototype shadowing), live `validator.nymtech.net` exit node matching, and measured clearnet vs mixnet latency across 6 real BNB flows.

---

## 2. Live BSC Testnet Deployment & EIP-712 v3 Attestation (Sourcify `exact_match`)

| Component | Address / Live TX Hash | Verification |
|---|---|---|
| **GhostWireRegistry v3.0** | `0xA2d16ADa57F94AFB2B0d357c70d08c9b25dc8DC9` | [Sourcify Exact Match](https://repo.sourcify.dev/97/0xA2d16ADa57F94AFB2B0d357c70d08c9b25dc8DC9) |
| **Deploy TX (v3.0)** | `0xec7af4300bdb6eb8fec05bfe0be006a1e81044c3e9e7eff7a4650db3ed2ef3f7` | [BscScan Testnet](https://testnet.bscscan.com/tx/0xec7af4300bdb6eb8fec05bfe0be006a1e81044c3e9e7eff7a4650db3ed2ef3f7) |
| **Live EIP-712 v3 MPT + Quorum Attestation TX** | `0xc4144ee149deec4fdf2f8e6024cd710587e9b213f9fb8d7392e0a54a58c3656b` | Block `#150702963` · MPT Depth `8` · Quorum `2/2` · Chains `4` |

---

## 3. Reproducible Verification (`24/24` Red-Team + Live BSC/opBNB MPT + MCP Tests PASS)

```bash
cd contracts && npm install && npx hardhat test
cd ../packages/ghostwire-sdk && npm install && npm test
cd ../ghostwire-mcp && npm test
```

All **15/15 Registry v3.0** contract tests + **8/8 SDK** tests (including live BSC Testnet & opBNB Testnet EIP-1186 MPT proofs + 1-wei/1-nonce spoof rejection) + **1/1 MCP Server** tests pass.
