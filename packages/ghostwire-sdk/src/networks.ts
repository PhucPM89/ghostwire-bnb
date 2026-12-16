export type BnbChainKey = 'bsc-testnet' | 'bsc-mainnet' | 'opbnb-mainnet';

export interface BnbNetworkConfig {
  key: BnbChainKey;
  chainId: number;
  name: string;
  symbol: string;
  explorerUrl: string;
  /** Pool A: strictly reserved for k-anonymous state reads (eth_getBalance, eth_call, eth_getTransactionCount). */
  readRpcPool: string[];
  /** Pool B: disjoint RPC infrastructure strictly reserved for raw signed tx broadcasts (eth_sendRawTransaction). */
  broadcastRpcPool: string[];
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
      'https://bsc-testnet.drpc.org',
    ],
    broadcastRpcPool: [
      'https://bsc-testnet.drpc.org',
      'https://bsc-testnet-rpc.publicnode.com',
    ],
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
      'https://bsc-dataseed2.defibit.io',
      'https://bsc-dataseed3.ninicoin.io',
    ],
  },
  'opbnb-mainnet': {
    key: 'opbnb-mainnet',
    chainId: 204,
    name: 'opBNB Mainnet',
    symbol: 'BNB',
    explorerUrl: 'https://opbnbscan.com',
    readRpcPool: [
      'https://opbnb-mainnet-rpc.bnbchain.org',
      'https://opbnb-rpc.publicnode.com',
    ],
    broadcastRpcPool: [
      'https://opbnb-rpc.publicnode.com',
      'https://opbnb-mainnet-rpc.bnbchain.org',
    ],
  },
};

/**
 * Pool of genuine high-activity BNB Chain addresses (system contracts, routers, bridges, validators)
 * used as baseline decoy candidates when live block harvesting is unavailable or supplemented.
 */
export const CANONICAL_BSC_DECOY_POOL: readonly string[] = [
  '0x0000000000000000000000000000000000001000',
  '0x0000000000000000000000000000000000001004',
  '0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c',
  '0xae13d989daC2f0dEbFf460aC112a837C89BAa7cd',
  '0x10ED43C718714eb63d5aA57B78B54704E256024E',
  '0x55d398326f99059fF775485246999027B3197955',
  '0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d',
  '0xe9e7CEA3DedcA5984780Bafc599bD69ADd087D56',
  '0x0E09FaBB73Bd3Ade0a17ECC321fD13a19e81cE82',
  '0x2170Ed0880ac9A755fd29B2688956BD959F933F8',
  '0x7130d2A12B9BCbFAe4f2634d864A1Ee1Ce3Ead9c',
  '0x13f4EA83D0bd40E75C8222255bc855a974568Dd4',
  '0xD99D1c33F9fC3444f8101754aBC46c52416550D1',
  '0xB8c77482e45F1F44dE1745F52C74426C631bDD52',
  '0x337610d27c682E347C9cD60BD4b3b107C9d34dDd',
  '0x64544969ed7EBf5f083679233325356EbE738930',
  '0xFa60D973F7642B748046464e165A65B7323b0DEE',
  '0xed24FC36d5Ee211Ea25A80239Fb8C4Cfd80f12Ee',
  '0x78867BbEeF44f2926bF57DD8C53683b21C291826',
  '0x8BaBbB98678facC7342735486C851ABD7A0d17Ca',
  '0x4B0F1812e5Df2A09796481Ff14017e6005508003',
  '0x8894E0a0c962CB723c1976a4421c95949bE2D4E3',
  '0xF977814e90dA44bFA03b6295A0616a897441aceC',
  '0x28C6c06298d514Db089934071355E5743bf21d60',
];
