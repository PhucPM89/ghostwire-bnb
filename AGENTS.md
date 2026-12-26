# AGENTS.md — GhostWire v3.0

- **Contract:** `contracts/contracts/GhostWireRegistry.sol` (`solc 0.8.24`, `viaIR: true`, EIP-712 version `"3"`).
- **SDK & MCP:** `packages/ghostwire-sdk` (`@ghostwire/bnb-nym-sdk`, EIP-1186 MPT verifier + 9-Vector Fail-Closed Firewall + Tri-Transport Smolmix) & `packages/ghostwire-mcp` (`@ghostwire/bnb-nym-mcp`, stdio MCP server across 4 BNB Stack chains).
- **Live BSC Testnet (Chain 97):** `0xA2d16ADa57F94AFB2B0d357c70d08c9b25dc8DC9` (Sourcify `exact_match`).
- **Test Gate:** `contracts` (`15/15 PASS`) + `packages/ghostwire-sdk` (`8/8 PASS` incl. live BSC/opBNB EIP-1186 MPT + 1-wei spoof detection) + `packages/ghostwire-mcp` (`1/1 PASS`).
- **Invariants:** Never query `eth_getProof` for a single naked address (always inside the `k`-anonymous decoy ring); always enforce Cross-RPC disjoint `stateRoot` quorum and Yellow Paper Appendix C canonical HP compact encoding; never allow silent clearnet fallback.
