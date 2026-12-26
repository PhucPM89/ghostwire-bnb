# GhostWire v6.0 — Dual-Exit Disjoint Nym Mixnet Privacy for BNB Wallets, Apps & Agents

> **Hide the route. Prove the state. Uncloak zero agents.**

- **Track:** Nym — Network Privacy for Wallets, Apps and Agents (BNB Privacy Hackathon)
- **Live App:** https://ghostwire-bnb.vercel.app
- **Repository:** https://github.com/PhucPM89/ghostwire-bnb

## Era-Defining Cryptographic & Network Breakthroughs (v6.0)
1. **On-Chain Enforced Dual-Exit Disjoint Nym Consensus (`GhostWireRegistry v4.0`, EIP-712 Version 4):**
   - Machine-enforces `readNymNodeId != broadcastNymNodeId`, pairwise-distinct `clearnetIpHash != readExitIpHash != broadcastExitIpHash`, `escapeVectorsBlocked >= 13`, `leakCount == 0`, `mptProofVerified == true`, `crossRpcQuorum >= 2`, and `e2eCipherCommitment != 0` on-chain (`SingleExitViolation()` reverts any single-exit tunnel!).
   - **Live 5-Hop Nym Mainnet Dual-Exit Proof on BSC Testnet:**
     - **Process A (Read / `k=8` MPT / ERC-8004 / X25519):** Nym Node `#3274` (`NL`, `91.226.227.188`, `0` clearnet sockets).
     - **Process B (Broadcast Only):** Nym Node `#2950` (`CA`, `128.127.180.224`, `0` clearnet sockets, `NL ⊥ CA`).
     - **Live EIP-712 v4 Dual-Exit Attestation TX:** [`0x652b4659...4f34`](https://testnet.bscscan.com/tx/0x652b4659ab0a2c2bb7cb3c85f5411b0e47b5c1f025f3ed3de7fd43358bf54f34).
2. **Controlled 13-Vector Fail-Closed Egress Escape Matrix (`0/13` Leaked vs `13/13` Plain Node.js):**
   - Blocks `fetch`, `Request`, TOCTOU URL getters, `WebSocket`, `http/https`, `net.connect`, `tls.connect`, `dns.lookup/resolve4`, `dgram` UDP, `undici`, plus WebRTC STUN & iframe escapes in browser.
3. **Wire-Size Zero-Variance Statistical Proof (`σ = 0.0000 B`, `0.0000 bits` Length Leakage):**
   - Across 100 envelopes spanning 4 BNB RPC methods (`eth_blockNumber`, `eth_getBalance`, `eth_getProof(k=8)`, `eth_sendRawTransaction`), plain RPC leaks `stdDev = 275.08 B` (`3.121 bits`) while GhostWire 4,096 B padded envelopes achieve exact `stdDev = 0.0000 B` (`0.0000 bits`) + Poisson timing cover (`CV = 0.95`).
4. **8-Tool AI Agent MCP Server + E2E X25519/AES-256-GCM ERC-8004 Agent Cipher:**
   - Exposes 8 MCP tools (including `ghostwire_seal_agent_call` & `ghostwire_open_agent_call`) and probes BNB ERC-8004 Registry (`0x8004A818BFB912233c491871b3d84c89A494BD9e`) strictly over Nym.

## Live BSC Testnet Contract (Sourcify `exact_match`)
- **`GhostWireRegistry v4.0`:** [`0x7ae3a3615Fdc76b7089c0339ec0A9A3A78f53632`](https://testnet.bscscan.com/address/0x7ae3a3615Fdc76b7089c0339ec0A9A3A78f53632) (Sourcify `exact_match`, Block `#150,757,074`).

## Verification Suite
- **8/8 Hardhat Solidity v4.0 Tests PASS** + **10/10 `@ghostwire/sdk` Tests PASS** + **8-Tool MCP Suite PASS** + **13/13 Escape Matrix PASS** + **100-Sample Zero-Variance Entropy Proof PASS**.
