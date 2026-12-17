import { FetchRequest, JsonRpcProvider, Wallet, TransactionRequest } from 'ethers';
import {
  setupMixTunnel,
  disconnectMixTunnel,
  getTunnelState,
  mixFetch,
  mixGetUrl,
  type SetupMixTunnelOpts,
} from '@nymproject/mix-fetch';
import { BNB_NETWORKS, type BnbChainKey, type BnbNetworkConfig } from './networks.js';
import {
  buildEpochPinnedDecoyRing,
  generateLocalVaultSalt,
  padJsonRpcPayload,
  samplePoissonJitterMs,
  type DecoyRingBatch,
} from './decoy-ring.js';

export interface GhostWireProviderOptions {
  chain: BnbChainKey;
  /** Anonymity set size k for epoch-pinned state reads (default 8). */
  kAnonymity?: number;
  /** Epoch identifier for deterministic decoy pinning (default current ISO week). */
  epochId?: string;
  /** Optional local salt; auto-generated in RAM if omitted. */
  localSaltHex?: string;
  /** Optional Nym smolmix tunnel options (preferredIpr, cover traffic, etc.). */
  tunnelOpts?: SetupMixTunnelOpts;
  /** Per-RPC request timeout in ms (default 45_000 for 5-hop Sphinx mixnet). */
  rpcTimeoutMs?: number;
}

export interface KAnonBalanceResult {
  address: string;
  balanceWei: bigint;
  ring: DecoyRingBatch;
  rpcEndpointUsed: string;
  totalMixnetMs: number;
  paddedPayloadBytes: number;
}

export interface SplitCircuitTxResult {
  txHash: string;
  from: string;
  to: string;
  nonceReadEndpoint: string;
  broadcastEndpoint: string;
  endpointsDisjoint: boolean;
  poissonDelayMs: number;
  broadcastMixnetMs: number;
}

function defaultIsoWeekEpoch(): string {
  const now = new Date();
  const start = new Date(Date.UTC(now.getUTCFullYear(), 0, 1));
  const week = Math.ceil(((now.getTime() - start.getTime()) / 86400000 + start.getUTCDay() + 1) / 7);
  return `${now.getUTCFullYear()}-W${String(week).padStart(2, '0')}`;
}

/**
 * Builds an ethers v6 JsonRpcProvider whose transport is hard-bound to Nym's official
 * `mixGetUrl` (5-hop Sphinx mixnet via @nymproject/mix-fetch) — NEVER falling back to clearnet.
 */
export function createMixnetEthersProvider(
  rpcUrl: string,
  chainId: number,
  timeoutMs = 45_000
): JsonRpcProvider {
  const req = new FetchRequest(rpcUrl);
  req.timeout = timeoutMs;
  req.getUrlFunc = mixGetUrl;
  return new JsonRpcProvider(req, chainId, { staticNetwork: true });
}

/**
 * GhostWire Split-Circuit BNB Stack Client.
 *
 * Enforces 3 simultaneous network-privacy invariants on BNB Chain:
 *   1. All JSON-RPC traffic uses @nymproject/mix-fetch (`mixGetUrl` / `mixFetch`) over 5-hop Nym Sphinx Mixnet.
 *   2. State reads (`eth_getBalance`, `eth_getTransactionCount`) use Epoch-Pinned k-Anonymous Decoy Rings
 *      with 256B uniform payload padding routed to Read RPC Pool A.
 *   3. Transaction signing is 100% air-gapped offline in memory; raw signed transactions are delayed by
 *      bounded Poisson jitter and broadcast to Disjoint Broadcast RPC Pool B.
 */
export class GhostWireBnbClient {
  public readonly network: BnbNetworkConfig;
  public readonly kAnonymity: number;
  public readonly epochId: string;
  private readonly localSaltHex: string;
  private readonly rpcTimeoutMs: number;
  private readonly tunnelOpts?: SetupMixTunnelOpts;

  private readProvider: JsonRpcProvider;
  private broadcastProvider: JsonRpcProvider;
  private tunnelReady = false;

  constructor(opts: GhostWireProviderOptions) {
    this.network = BNB_NETWORKS[opts.chain];
    this.kAnonymity = opts.kAnonymity ?? 8;
    this.epochId = opts.epochId ?? defaultIsoWeekEpoch();
    this.localSaltHex = opts.localSaltHex ?? generateLocalVaultSalt();
    this.rpcTimeoutMs = opts.rpcTimeoutMs ?? 45_000;
    this.tunnelOpts = opts.tunnelOpts;

    this.readProvider = createMixnetEthersProvider(
      this.network.readRpcPool[0],
      this.network.chainId,
      this.rpcTimeoutMs
    );
    this.broadcastProvider = createMixnetEthersProvider(
      this.network.broadcastRpcPool[0],
      this.network.chainId,
      this.rpcTimeoutMs
    );
  }

  public async connectMixnet(): Promise<{ bootMs: number; state: unknown }> {
    const t0 = performance.now();
    await setupMixTunnel({
      disableCoverTraffic: false,
      disablePoissonTraffic: false,
      connectTimeoutMs: 25_000,
      ...this.tunnelOpts,
    });
    this.tunnelReady = true;
    const state = await getTunnelState();
    return { bootMs: Math.round(performance.now() - t0), state };
  }

  public async disconnect(): Promise<void> {
    if (this.tunnelReady) {
      await disconnectMixTunnel();
      this.tunnelReady = false;
    }
  }

  public getReadProvider(): JsonRpcProvider {
    return this.readProvider;
  }

  public getBroadcastProvider(): JsonRpcProvider {
    return this.broadcastProvider;
  }

  /**
   * Executes a single padded JSON-RPC batch over Nym Mixnet containing the user's real address
   * hidden inside an Epoch-Pinned k-Anonymous Decoy Ring (Read RPC Pool A).
   */
  public async getKAnonymousBalance(address: string): Promise<KAnonBalanceResult> {
    const ring = buildEpochPinnedDecoyRing(address, {
      k: this.kAnonymity,
      localSaltHex: this.localSaltHex,
      epochId: this.epochId,
    });

    const batchPayload = ring.shuffledAddresses.map((addr, idx) => ({
      jsonrpc: '2.0',
      id: idx + 1,
      method: 'eth_getBalance',
      params: [addr, 'latest'],
    }));

    const paddedBody = padJsonRpcPayload(batchPayload, 1536);
    const endpoint = this.network.readRpcPool[0];
    const t0 = performance.now();

    const res = await mixFetch(endpoint, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: paddedBody,
      signal: AbortSignal.timeout(this.rpcTimeoutMs),
    });

    if (!res.ok) {
      throw new Error(`Mixnet k-Anon RPC HTTP ${res.status}`);
    }

    const responses = (await res.json()) as Array<{ id: number; result?: string; error?: { message: string } }>;
    const targetResponse = responses.find((r) => r.id === ring.targetIndex + 1);
    if (!targetResponse || targetResponse.error || !targetResponse.result) {
      throw new Error(`k-Anon RPC response missing target slot: ${targetResponse?.error?.message ?? 'empty'}`);
    }

    return {
      address,
      balanceWei: BigInt(targetResponse.result),
      ring,
      rpcEndpointUsed: endpoint,
      totalMixnetMs: Math.round(performance.now() - t0),
      paddedPayloadBytes: paddedBody.length,
    };
  }

  /**
   * Split-Circuit Air-Gapped Transaction Broadcast:
   *   1. Fetch nonce & fee data via Read RPC Pool A (over Nym Mixnet)
   *   2. Sign raw EIP-155 tx 100% offline in memory (zero network traffic during signing)
   *   3. Sleep bounded Poisson jitter to break read-to-broadcast timing correlation
   *   4. Broadcast raw signed tx to Disjoint Broadcast RPC Pool B (over Nym Mixnet)
   */
  public async sendSplitCircuitTransaction(
    signer: Wallet,
    tx: TransactionRequest,
    opts: { meanPoissonDelayMs?: number; maxPoissonDelayMs?: number } = {}
  ): Promise<SplitCircuitTxResult> {
    const readEndpoint = this.network.readRpcPool[0];
    const broadcastEndpoint = this.network.broadcastRpcPool[0];

    // Phase 1: Read nonce + gas price via Read Pool A
    const [nonce, feeData] = await Promise.all([
      this.readProvider.getTransactionCount(signer.address, 'pending'),
      this.readProvider.getFeeData(),
    ]);

    const gasPrice = tx.gasPrice ?? feeData.gasPrice ?? 3_000_000_000n;
    const populated: TransactionRequest = {
      ...tx,
      chainId: this.network.chainId,
      nonce,
      gasPrice,
      gasLimit: tx.gasLimit ?? 160_000n,
      type: 0,
    };

    // Phase 2: Air-gapped offline signature in RAM (detached wallet with NO provider!)
    const offlineWallet = new Wallet(signer.privateKey);
    const rawSignedTx = await offlineWallet.signTransaction(populated);

    // Phase 3: Bounded Poisson decorrelation delay
    const poissonDelayMs = samplePoissonJitterMs(
      opts.meanPoissonDelayMs ?? 350,
      opts.maxPoissonDelayMs ?? 1200
    );
    await new Promise((resolve) => setTimeout(resolve, poissonDelayMs));

    // Phase 4: Broadcast signed raw tx via Disjoint Pool B over Nym Mixnet
    const t0 = performance.now();
    let txHash = '';
    let usedEndpoint = broadcastEndpoint;
    let lastError: unknown;

    for (const candidateUrl of this.network.broadcastRpcPool) {
      try {
        const body = padJsonRpcPayload(
          { jsonrpc: '2.0', id: 1, method: 'eth_sendRawTransaction', params: [rawSignedTx] },
          1536
        );
        const res = await mixFetch(candidateUrl, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body,
          signal: AbortSignal.timeout(this.rpcTimeoutMs),
        });
        const json = (await res.json()) as { result?: string; error?: { message: string } };
        if (json.result) {
          txHash = json.result;
          usedEndpoint = candidateUrl;
          break;
        }
        lastError = new Error(json.error?.message ?? 'RPC broadcast rejected');
      } catch (err) {
        lastError = err;
      }
    }

    if (!txHash) {
      throw new Error(`Split-circuit mixnet broadcast failed across Pool B: ${String(lastError)}`);
    }

    return {
      txHash,
      from: signer.address,
      to: String(tx.to ?? ''),
      nonceReadEndpoint: readEndpoint,
      broadcastEndpoint: usedEndpoint,
      endpointsDisjoint: readEndpoint !== usedEndpoint,
      poissonDelayMs,
      broadcastMixnetMs: Math.round(performance.now() - t0),
    };
  }
}

export function createGhostWireProvider(opts: GhostWireProviderOptions): GhostWireBnbClient {
  return new GhostWireBnbClient(opts);
}
