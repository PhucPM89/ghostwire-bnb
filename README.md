# GhostWire v5.0 — Dual-Entry + Dual-Exit Disjoint Nym Process Isolation, E2E X25519 ERC-8004 Agent Cipher, k-Anonymous EIP-1186 MPT & BNB AI Agent MCP Server

> **Hide the route. Prove the state. Uncloak zero agents.**
> *The world's first Nym 5-hop Sphinx privacy stack on BNB Chain uniting Dual-Entry + Dual-Exit Process-Isolated Nym Circuits (NL Node `#3274` ⊥ CZ Node `#3509`), E2E X25519/AES-256-GCM Encrypted ERC-8004 Agent Envelopes, `k=8` EIP-1186 MPT State Proofs + Cross-RPC Quorum, 13-Vector Escape Control Matrix (`0/13` leaked), and a 6-tool Fail-Closed BNB AI Agent MCP Server across all 4 BNB Stack chains.*

**Track:** Nym — Network Privacy for Wallets, Apps and Agents (`BNB Privacy Hackathon` · `72` submitted entries)
**Live App:** [https://ghostwire-bnb.vercel.app](https://ghostwire-bnb.vercel.app)
**Network:** BNB Smart Chain Testnet (`97`), BSC Mainnet (`56`), opBNB Testnet (`5611`), opBNB Mainnet (`204`)

---

## 1. Era-Defining First-Principles Breakthroughs (Why 0/72 Nym Rivals Match GhostWire v5.0)

1. **Dual-Entry + Dual-Exit Disjoint Nym Process Isolation ([`verify-dual-exit-v5.mjs`](scripts/verify-dual-exit-v5.mjs)):**
   - Kills the single-compromised-Exit-IPR correlation attack that breaks every single-tunnel Nym wallet:
     - **Isolated Process A (Read / `k=8` MPT / ERC-8004 / X25519):** Routes through Entry GW `nym-exit.ch-2.spectredao.net` → **Exit Node `#3274` (Netherlands `NL`, `91.226.227.188`)** with **`0` unauthorized clearnet sockets**.
     - **Isolated Process B (TX Broadcast ONLY):** Routes through strictly different Entry GW `nym-exit.are1.craftdome.app` → **Exit Node `#3509` (Czechia `CZ`, `38.45.82.84`)** over Disjoint RPC Pool B (`bnbchain.org`) with **`0` unauthorized clearnet sockets**!
   - Neither Pool A, Pool B, Entry GW A/B, nor Exit IPR A/B EVER sees both halves of the transaction lifecycle!
2. **E2E X25519 + HKDF-SHA256 + AES-256-GCM Encrypted ERC-8004 Agent Envelope ([`e2e-agent-cipher.ts`](packages/ghostwire-sdk/src/e2e-agent-cipher.ts)):**
   - Even if a Nym Exit IPR inspects exit traffic, GhostWire seals ERC-8004 AI-agent prompts & EVM intents with ephemeral X25519 ECDH + AES-256-GCM bound to the agent's on-chain ID — rejecting 1-bit tampering or cross-agent replay.
3. **`k=8` EIP-1186 Merkle-Patricia State-Proof Ring + Cross-RPC `stateRoot` Quorum + Canonical ERC-8004 Registry (`0x8004...BD9e`) Over Nym:**
   - Verifies Yellow Paper Keccak-256 RLP MPT proofs inside a `k=8` decoy ring (defeating +1 wei / +1 nonce RPC/exit spoofing) AND probes canonical BNB ERC-8004 `AgentIdentity` 100% over Nym Mixnet.
4. **13-Vector Controlled Escape Matrix (`0/13` Leaked) + 6-Tool BNB AI Agent MCP Server (`packages/ghostwire-mcp`):**
   - Plain Node.js leaks `13/13`; GhostWire Fail-Closed blocks **`13/13` (`0` leaked)** across `fetch`, `Request.url` shadow, `toString()` TOCTOU, clearnet `WebSocket`, Trojan `:9001`, `ws://` downgrade, `XHR`, `sendBeacon`, `EventSource`, `WebRTC`, and `WebTransport`.

---

## 2. Live BSC Testnet Deployment & Dual-Exit 100%-Over-Nym TX Proofs (Sourcify `exact_match`)

| Component / Live Dual-Exit Nym Proof | Address / Live TX Hash | Verification / Live Result |
|---|---|---|
| **GhostWireRegistry v3.0** | `0xA2d16ADa57F94AFB2B0d357c70d08c9b25dc8DC9` | [Sourcify Exact Match](https://repo.sourcify.dev/97/0xA2d16ADa57F94AFB2B0d357c70d08c9b25dc8DC9) |
| **LIVE Dual-Exit (`NL #3274` ⊥ `CZ #3509`) EIP-712 v3 TX** | `0x082710692d744b68486154026811db7e944e98ddb4e0a19dbbcad6bb99c2d6b3` | **`0` Leaks · Strictly Disjoint Entry & Exit!** |
| **LIVE 9-Flow 4-Chain Over-Nym EIP-712 v3 TX (DK `#3067`)** | `0x152ec6a70dfc301c8202d37239be6e1a003e08e2282aa6b259f98a5bb14088c8` | Block `#150708202` · `0` Leaks · `k=8` MPT |
| **LIVE 100%-Over-Nym Split-Circuit BNB Transfer TX** | `0x7a567f6edf2fb3beda39f84790f1c8c5f67b2ff75f47a7881813060fcae29d2e` | Disjoint Pool A -> Pool B · `441ms` Poisson |
| **Canonical ERC-8004 Registry (Probed Over Nym)** | `0x8004A818BFB912233c491871b3d84c89A494BD9e` | `AgentIdentity (AGENT)` · 100% Over Nym |

---

## 3. Reproducible Verification (`26/26` Registry + SDK + Live MPT + ERC-8004 + X25519 + MCP Tests PASS + `13/13` Escape Matrix)

```bash
cd contracts && npm install && npx hardhat test
cd ../packages/ghostwire-sdk && npm install && npm test
cd ../ghostwire-mcp && npm test
cd ../.. && node scripts/escape-matrix-v5.mjs
```
