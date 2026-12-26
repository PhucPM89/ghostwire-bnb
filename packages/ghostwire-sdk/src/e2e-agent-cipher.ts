/**
 * GhostWire v5.0 — E2E Encrypted ERC-8004 AI-Agent Envelope (X25519 ECDH + HKDF-SHA256 + AES-256-GCM)
 *
 * Defeats even a COMPROMISED NYM EXIT IPR:
 *   When an AI Agent or Wallet invokes a remote ERC-8004 BNB Agent over the 5-hop Nym Mixnet,
 *   the payload (prompt, target contract, wallet intent) is sealed end-to-end using an ephemeral
 *   X25519 keypair + HKDF-SHA256 domain separation + AES-256-GCM AEAD bound to the target agent's
 *   ERC-8004 on-chain public key. Even a hostile Exit Node inspecting exit traffic sees ONLY
 *   authenticated ciphertext and ZERO plaintext prompt or EVM intent!
 */
import { ethers } from 'ethers';

export interface E2EAgentKeyPair {
  publicKeyRawHex: string; // 32-byte raw X25519 public key (0x-prefixed)
  privateKeyPkcs8Hex: string; // PKCS8 DER private key (kept local, never transmitted)
}

export interface SealedE2EAgentEnvelope {
  version: 'ghostwire-e2e-v1';
  algorithm: 'X25519-HKDF-SHA256-AES-256-GCM';
  ephemeralPubKeyHex: string;
  ivHex: string;
  aadAgentId: string;
  ciphertextHex: string;
}

function getSubtle(): SubtleCrypto {
  const s = globalThis.crypto?.subtle;
  if (!s) throw new Error('WebCrypto SubtleCrypto unavailable in this runtime');
  return s;
}

function toHex(buf: ArrayBuffer | Uint8Array): string {
  return ethers.hexlify(buf instanceof Uint8Array ? buf : new Uint8Array(buf));
}

function fromHex(hex: string): Uint8Array<ArrayBuffer> {
  const bytes = ethers.getBytes(hex);
  const out = new Uint8Array(new ArrayBuffer(bytes.length));
  out.set(bytes);
  return out;
}

/**
 * Generates a fresh X25519 keypair for an ERC-8004 Nym AI Agent.
 */
export async function generateE2EAgentKeyPair(): Promise<E2EAgentKeyPair> {
  const subtle = getSubtle();
  const kp = (await subtle.generateKey({ name: 'X25519' }, true, ['deriveBits'])) as CryptoKeyPair;
  const rawPub = await subtle.exportKey('raw', kp.publicKey);
  const pkcs8Priv = await subtle.exportKey('pkcs8', kp.privateKey);
  return {
    publicKeyRawHex: toHex(rawPub),
    privateKeyPkcs8Hex: toHex(pkcs8Priv),
  };
}

async function deriveAesGcmKey(sharedSecret: ArrayBuffer, saltBytes: Uint8Array<ArrayBuffer>, aadAgentId: string): Promise<CryptoKey> {
  const subtle = getSubtle();
  const hkdfBase = await subtle.importKey('raw', sharedSecret, 'HKDF', false, ['deriveKey']);
  const info = new TextEncoder().encode(`ghostwire-erc8004-e2e-v1:${aadAgentId}`);
  return subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: saltBytes, info },
    hkdfBase,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

/**
 * Seals a JSON agent invocation payload to the recipient ERC-8004 agent's X25519 public key.
 * Uses a fresh ephemeral X25519 keypair + random 96-bit IV per message (forward secrecy!).
 */
export async function sealE2EAgentPayload(
  recipientPublicKeyRawHex: string,
  aadAgentId: string,
  payload: unknown
): Promise<SealedE2EAgentEnvelope> {
  const subtle = getSubtle();
  const eph = (await subtle.generateKey({ name: 'X25519' }, true, ['deriveBits'])) as CryptoKeyPair;
  const ephPubRaw = new Uint8Array(await subtle.exportKey('raw', eph.publicKey));
  const recipientPub = await subtle.importKey('raw', fromHex(recipientPublicKeyRawHex), { name: 'X25519' }, false, []);

  const shared = await subtle.deriveBits({ name: 'X25519', public: recipientPub }, eph.privateKey, 256);
  const iv = new Uint8Array(new ArrayBuffer(12));
  globalThis.crypto.getRandomValues(iv);

  const salt = new Uint8Array(new ArrayBuffer(ephPubRaw.length));
  salt.set(ephPubRaw);
  const aesKey = await deriveAesGcmKey(shared, salt, aadAgentId);
  const plaintext = new TextEncoder().encode(JSON.stringify(payload));
  const aad = new TextEncoder().encode(aadAgentId);
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, aesKey, plaintext);

  return {
    version: 'ghostwire-e2e-v1',
    algorithm: 'X25519-HKDF-SHA256-AES-256-GCM',
    ephemeralPubKeyHex: toHex(ephPubRaw),
    ivHex: toHex(iv),
    aadAgentId,
    ciphertextHex: toHex(ct),
  };
}

/**
 * Opens an authenticated E2E envelope with the ERC-8004 agent's local X25519 private key.
 * Hard-fails (throws) on even 1-bit ciphertext tampering or AAD agentId mismatch!
 */
export async function openE2EAgentPayload<T = unknown>(
  recipientPrivateKeyPkcs8Hex: string,
  envelope: SealedE2EAgentEnvelope
): Promise<T> {
  const subtle = getSubtle();
  const privKey = await subtle.importKey('pkcs8', fromHex(recipientPrivateKeyPkcs8Hex), { name: 'X25519' }, false, [
    'deriveBits',
  ]);
  const ephPubBytes = fromHex(envelope.ephemeralPubKeyHex);
  const ephPub = await subtle.importKey('raw', ephPubBytes, { name: 'X25519' }, false, []);
  const shared = await subtle.deriveBits({ name: 'X25519', public: ephPub }, privKey, 256);

  const aesKey = await deriveAesGcmKey(shared, ephPubBytes, envelope.aadAgentId);
  const aad = new TextEncoder().encode(envelope.aadAgentId);
  const pt = await subtle.decrypt(
    { name: 'AES-GCM', iv: fromHex(envelope.ivHex), additionalData: aad },
    aesKey,
    fromHex(envelope.ciphertextHex)
  );
  return JSON.parse(new TextDecoder().decode(pt)) as T;
}
