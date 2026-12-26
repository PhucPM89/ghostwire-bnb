import test from 'node:test';
import assert from 'node:assert/strict';
import { handleMcpRequest, MCP_PROTOCOL_VERSION, SERVER_INFO } from '../src/server.mjs';
import { generateE2EAgentKeyPair } from '../../ghostwire-sdk/dist/index.js';

test('GhostWire v6.0 BNB AI Agent MCP Server: 8 tools incl. X25519 E2E Seal/Open, ERC-8004, multi-chain & MPT', async () => {
  const init = await handleMcpRequest({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
  assert.equal(init.result.protocolVersion, MCP_PROTOCOL_VERSION);
  assert.equal(init.result.serverInfo.name, SERVER_INFO.name);

  const list = await handleMcpRequest({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} });
  const names = list.result.tools.map((t) => t.name);
  assert.equal(names.length, 8);
  assert.ok(names.includes('ghostwire_verified_account'));
  assert.ok(names.includes('ghostwire_verify_mpt_proof'));
  assert.ok(names.includes('ghostwire_firewall_status'));
  assert.ok(names.includes('ghostwire_build_erc8004_nym_card'));
  assert.ok(names.includes('ghostwire_resolve_erc8004_agent'));
  assert.ok(names.includes('ghostwire_seal_agent_call'));
  assert.ok(names.includes('ghostwire_open_agent_call'));

  // Test E2E X25519 + AES-256-GCM Seal -> Open roundtrip via MCP
  const kp = await generateE2EAgentKeyPair();
  const sealedRes = await handleMcpRequest({
    jsonrpc: '2.0',
    id: 6,
    method: 'tools/call',
    params: {
      name: 'ghostwire_seal_agent_call',
      arguments: {
        recipientPublicKeyHex: kp.publicKeyRawHex,
        payload: JSON.stringify({ action: 'swap', maxSlippageBps: 25 }),
        aad: 'erc8004:bsc:42',
      },
    },
  });
  assert.equal(sealedRes.result.isError, false);
  const { envelope } = JSON.parse(sealedRes.result.content[0].text);
  const openedRes = await handleMcpRequest({
    jsonrpc: '2.0',
    id: 7,
    method: 'tools/call',
    params: {
      name: 'ghostwire_open_agent_call',
      arguments: {
        recipientPrivateKeyHex: kp.privateKeyPkcs8Hex,
        envelope,
      },
    },
  });
  assert.equal(openedRes.result.isError, false);
  const opened = JSON.parse(openedRes.result.content[0].text);
  assert.equal(opened.authenticated, true);
  assert.equal(JSON.parse(opened.plaintext).action, 'swap');

  const ercCard = await handleMcpRequest({
    jsonrpc: '2.0',
    id: 5,
    method: 'tools/call',
    params: {
      name: 'ghostwire_build_erc8004_nym_card',
      arguments: {
        name: 'GhostWire-Agent-Zero',
        description: 'Zero-clearnet ERC-8004 agent over Nym 5-hop mixnet',
        nymAddress: 'nym://ghostwire-agent-demo',
      },
    },
  });
  assert.equal(ercCard.result.isError, false);
  const parsedCard = JSON.parse(ercCard.result.content[0].text);
  assert.equal(parsedCard.card.ghostwirePrivacy.clearnetExposed, false);
  assert.ok(parsedCard.dataUri.startsWith('data:application/json;base64,'));

  const nets = await handleMcpRequest({
    jsonrpc: '2.0',
    id: 3,
    method: 'tools/call',
    params: { name: 'ghostwire_list_networks', arguments: {} },
  });
  assert.equal(nets.result.isError, false);
  const parsedNets = JSON.parse(nets.result.content[0].text);
  assert.equal(parsedNets.length, 4); // bsc-testnet, bsc-mainnet, opbnb-testnet, opbnb-mainnet

  // Offline MPT spoof check via MCP tool
  const fakeCheck = await handleMcpRequest({
    jsonrpc: '2.0',
    id: 4,
    method: 'tools/call',
    params: {
      name: 'ghostwire_verify_mpt_proof',
      arguments: {
        address: '0xC98302d93a5F851bC31aFC75877432774B9938fF',
        stateRoot: '0x' + '11'.repeat(32),
        proof: { address: '0xC98302d93a5F851bC31aFC75877432774B9938fF', balance: '0x10', nonce: '0x0', accountProof: [] },
      },
    },
  });
  const mptOut = JSON.parse(fakeCheck.result.content[0].text);
  assert.equal(mptOut.verified, false);
  assert.equal(mptOut.reason, 'MPT_PROOF_EMPTY');
});
