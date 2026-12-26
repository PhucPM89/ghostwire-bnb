# GhostWire v4.0 — Zero-Trust k-Anonymous EIP-1186 MPT + ERC-8004 Nym Mixnet Engine & BNB AI Agent MCP Server

> **Hide the route through 5 Sphinx hops. Prove the state against `stateRoot` inside a `k`-anonymous decoy ring. Discover ERC-8004 agents over Nym. Trust neither the network nor the RPC.**
> *The only Nym privacy stack on BNB Chain uniting Tri-Transport Smolmix (`mixFetch` + `mixDNS` + `MixWebSocket`), 9-Vector Fail-Closed Egress Firewall (`0` post-bootstrap clearnet sockets), `k`-Anonymous EIP-1186 Merkle-Patricia Trie Verification + Disjoint Cross-RPC Header Quorum, Canonical ERC-8004 Zero-Clearnet Agent Discovery, and a Fail-Closed BNB AI Agent MCP Server across all 4 BNB Stack chains.*

**Track:** Nym — Network Privacy for Wallets, Apps and Agents (`BNB Privacy Hackathon` · `72` submitted entries)
**Live App:** [https://ghostwire-bnb.vercel.app](https://ghostwire-bnb.vercel.app)
**Network:** BNB Smart Chain Testnet (`97`), BSC Mainnet (`56`), opBNB Testnet (`5611`), opBNB Mainnet (`204`)

---

## 1. First-Principles Breakthroughs (Why 0/72 Nym Rivals Match GhostWire v4.0)

Across all **72** Nym track submissions, top rivals each solve only one piece: `Deadrop` focuses on browser-iframe traffic routing without EIP-1186 MPT proofs or ERC-8004, `Burrow` focuses on ERC-8004 identity cards without `k`-anonymous MPT proofs or MCP, and `VeilVerify` calls `eth_getProof(realAddress)` alone (instantly doxxing the user's address!). **GhostWire v4.0** unites ALL FOUR pillars — **Wallets, Apps, ERC-8004 Identities, AND AI Agent MCP** — with **live 100%-over-Nym BSC Testnet TXs and `0` clearnet leaks**:

1. **`k`-Anonymous EIP-1186 Merkle-Patricia State-Proof Ring + Disjoint Cross-RPC Header Quorum (`mpt-verifier.ts`):**
   - Atomically batches `[eth_getBlockByNumber("latest"), eth_getProof(addr_0..k-1, [], "latest")]` across all `k=8` EOAs in the Epoch-Pinned Decoy Ring (2048B constant padding) over Nym 5-hop mixnet to **Pool A**, cross-checks `blockHash` & `stateRoot` against **Disjoint Pool B**, and verifies the full Yellow Paper Appendix C/D Keccak-256 RLP MPT trie client-side (hard-failing on a **+1 wei** balance or **+1 nonce** spoof!).
   - **LIVE-VERIFIED OVER NYM MIXNET:** Block `#150708109`, `proofDepth = 8`, `crossRpcQuorumAgreed = true`, `6,941 ms`.
2. **Canonical ERC-8004 Zero-Clearnet Agent Identity Discovery over Nym (`erc8004-nym.ts`):**
   - Resolves BNB Chain's canonical ERC-8004 Agent Identity Registry (`0x8004A818BFB912233c491871b3d84c89A494BD9e`) **100% over the 5-hop Nym Mixnet** (live verified: `AgentIdentity (AGENT)`, `130B` proxy), audits clearnet vs Nym endpoints, and mints Zero-Clearnet ERC-8004 Nym/SURB registration JSON cards (`clearnetExposed: false`).
3. **Fail-Closed Nym-Routed BNB AI Agent MCP Server (`packages/ghostwire-mcp`, 6 Tools):**
   - Real Model Context Protocol (`MCP 2024-11-05` JSON-RPC 2.0 over stdio) server for Claude, Cursor, Antigravity, and OpenClaw AI agents across **all 4 BNB Stack chains** (`BSC 97`, `BSC 56`, `opBNB 5611`, `opBNB 204`) with ERC-8004 card generation/resolution + `k`-anonymous MPT account queries locked behind the Fail-Closed Egress Firewall.
4. **Live 100%-Over-Nym Broadcast TXs & `0` Unauthorized Clearnet Sockets (`ROUTING_REPORT.md`):**
   - Verified via Node.js `diagnostics_channel('net.client.socket')` + 9-Vector Fail-Closed Egress Firewall armed during broadcast: **Exit IP `81.27.110.207`** matched live `validator.nymtech.net` **Node `#3067` (`dk1.oceanus-nym-vpn-exit.ch`, DK)**, **`0` post-bootstrap unauthorized clearnet TCP sockets**, and **2 real signed BSC Testnet TXs broadcast 100% over Nym Mixnet**!

---

## 2. Live BSC Testnet Deployment & 100%-Over-Nym Broadcast TXs (Sourcify `exact_match`)

| Component / Live Nym Proof | Address / Live TX Hash | Verification / Live Result |
|---|---|---|
| **GhostWireRegistry v3.0** | `0xA2d16ADa57F94AFB2B0d357c70d08c9b25dc8DC9` | [Sourcify Exact Match](https://repo.sourcify.dev/97/0xA2d16ADa57F94AFB2B0d357c70d08c9b25dc8DC9) |
| **Deploy TX (v3.0)** | `0xec7af4300bdb6eb8fec05bfe0be006a1e81044c3e9e7eff7a4650db3ed2ef3f7` | [BscScan Testnet](https://testnet.bscscan.com/tx/0xec7af4300bdb6eb8fec05bfe0be006a1e81044c3e9e7eff7a4650db3ed2ef3f7) |
| **Live 100%-Over-Nym EIP-712 v3 Attestation TX** | `0x152ec6a70dfc301c8202d37239be6e1a003e08e2282aa6b259f98a5bb14088c8` | Block `#150708202` · Nym Node `#3067` (DK) · `0` leaks · `9` flows · `4` chains |
| **Live 100%-Over-Nym Split-Circuit Transfer TX** | `0x7a567f6edf2fb3beda39f84790f1c8c5f67b2ff75f47a7881813060fcae29d2e` | Disjoint Pool A (`publicnode`) -> Pool B (`bnbchain.org`) · `441ms` Poisson |
| **Canonical ERC-8004 Registry (Probed Over Nym)** | `0x8004A818BFB912233c491871b3d84c89A494BD9e` | `AgentIdentity (AGENT)` · Verified 100% over Nym Mixnet |

---

## 3. Reproducible Verification (`25/25` Registry + SDK + Live BSC/opBNB MPT + ERC-8004 + MCP Tests PASS)

```bash
cd contracts && npm install && npx hardhat test
cd ../packages/ghostwire-sdk && npm install && npm test
cd ../ghostwire-mcp && npm test
```
