export type BnbChainKey = 'bsc-testnet' | 'bsc-mainnet' | 'opbnb-testnet' | 'opbnb-mainnet';

export interface BnbNetworkConfig {
  key: BnbChainKey;
  chainId: number;
  name: string;
  symbol: string;
  explorerUrl: string;
  /** Pool A: strictly reserved for k-anonymous state reads (eth_getProof, eth_getBalance, eth_call, eth_getTransactionCount). */
  readRpcPool: string[];
  /** Pool B: STRICTLY DISJOINT RPC infrastructure reserved for Cross-RPC Header Quorum & raw signed tx broadcasts. */
  broadcastRpcPool: string[];
  /** Dedicated EIP-1186 eth_getProof-capable RPC endpoint inside Pool A. */
  proofRpcUrl: string;
  /** Independent header-quorum verifier RPC (disjoint host from proofRpcUrl). */
  quorumHeaderRpcUrl: string;
}

export const BNB_NETWORKS: Record<BnbChainKey, BnbNetworkConfig> = {
  'bsc-testnet': {
    key: 'bsc-testnet',
    chainId: 97,
    name: 'BNB Smart Chain Testnet',
    symbol: 'tBNB',
    explorerUrl: 'https://testnet.bscscan.com',
    readRpcPool: [
      'https://bsc-testnet-rpc.publicnode.com',
      'https://data-seed-prebsc-1-s1.bnbchain.org:8545',
    ],
    broadcastRpcPool: [
      'https://data-seed-prebsc-2-s1.bnbchain.org:8545',
      'https://bsc-testnet.drpc.org',
      'https://endpoints.omniatech.io/v1/bsc/testnet/public',
    ],
    proofRpcUrl: 'https://bsc-testnet-rpc.publicnode.com',
    quorumHeaderRpcUrl: 'https://data-seed-prebsc-1-s1.bnbchain.org:8545',
  },
  'bsc-mainnet': {
    key: 'bsc-mainnet',
    chainId: 56,
    name: 'BNB Smart Chain Mainnet',
    symbol: 'BNB',
    explorerUrl: 'https://bscscan.com',
    readRpcPool: [
      'https://bsc-rpc.publicnode.com',
      'https://bsc-dataseed1.bnbchain.org',
    ],
    broadcastRpcPool: [
      'https://bsc.drpc.org',
      'https://bsc-dataseed2.defibit.io',
    ],
    proofRpcUrl: 'https://bsc-rpc.publicnode.com',
    quorumHeaderRpcUrl: 'https://bsc-dataseed1.bnbchain.org',
  },
  'opbnb-testnet': {
    key: 'opbnb-testnet',
    chainId: 5611,
    name: 'opBNB Testnet',
    symbol: 'tBNB',
    explorerUrl: 'https://testnet.opbnbscan.com',
    readRpcPool: [
      'https://opbnb-testnet-rpc.bnbchain.org',
    ],
    broadcastRpcPool: [
      'https://opbnb-testnet.nodereal.io/v1/e9a36765eb8a40b9bd12e680a1fd2bc5',
    ],
    proofRpcUrl: 'https://opbnb-testnet-rpc.bnbchain.org',
    quorumHeaderRpcUrl: 'https://opbnb-testnet-rpc.bnbchain.org',
  },
  'opbnb-mainnet': {
    key: 'opbnb-mainnet',
    chainId: 204,
    name: 'opBNB Mainnet',
    symbol: 'BNB',
    explorerUrl: 'https://opbnbscan.com',
    readRpcPool: [
      'https://opbnb-rpc.publicnode.com',
    ],
    broadcastRpcPool: [
      'https://opbnb-mainnet-rpc.bnbchain.org',
    ],
    proofRpcUrl: 'https://opbnb-rpc.publicnode.com',
    quorumHeaderRpcUrl: 'https://opbnb-mainnet-rpc.bnbchain.org',
  },
};

/**
 * Red-Team v2.0 Fix [CRITICAL-3]: Pure EOA-only fallback pool (ZERO system contracts / ERC-20 tokens!)
 * Supplemented at runtime by live active EOA harvesting from recent BSC block `tx.from` senders
 * so a hostile RPC cannot subtract contract addresses via `eth_getCode != 0x`!
 */
export const CANONICAL_BSC_DECOY_POOL: readonly string[] = [
  '0x8894E0a0c962CB723c1976a4421c95949bE2D4E3',
  '0xF977814e90dA44bFA03b6295A0616a897441aceC',
  '0x28C6c06298d514Db089934071355E5743bf21d60',
  '0x21a31Ee1afC51d94C2eFcCAa2092aD1028285549',
  '0xDFd5293D8e347dFe59E90eFd55b2956a1343963d',
  '0x56Eddb7aa87536c09CCc2793473599fD21A8b17F',
  '0x9696f59E4d72E237BE84fFD425DCaD154Bf96976',
  '0x4976A4A02f38326660D17bf34b431dC6e2eb2327',
  '0xD551234Ae421e3BCBA99A0Da6d736074f22192FF',
  '0x3f5CE5FBFe3E9af3971dD833D26bA9b5C936f0bE',
  '0x0681d8Db095565FE8A346fA0277bFfdE9C0eDBBF',
  '0xFE9e8709d3215310075d67E3ed32A380CCf451C8',
  '0x4E9ce36E442e55EcD9025B9a6E0D88485d628A67',
  '0xBE0eB53F46cd790Cd13851d5EFf43D12404d33E8',
  '0x3cD751E6b0078Be393132286c442345e5DC49699',
  '0xb5d85CBf7cB3EE0D56b3bB207D5Fc4B82f43F511',
  '0xeb2629a2734e272Bcc07BDA959863f316F4bD4Cf',
  '0x71660c4005BA85c37ccec55d0C4493E66Fe775d3',
  '0x503828976D22510aad0201ac7EC88293211D23Da',
  '0xddFabCdc4D8FfC6d5beaf154f18B778f892A0740',
  '0xA090e606E30bD747d4E6245a1517EbE430F0057e',
  '0x267be1C1D684F78cb4F6a176C4911b741E4Ffdc0',
  '0x0A869d79a7052C7f1b55a8EbAbbEa3420F0D1E13',
  '0xE853c56864A2ebe4576a807D26Fdc4A0adA51919',
];
