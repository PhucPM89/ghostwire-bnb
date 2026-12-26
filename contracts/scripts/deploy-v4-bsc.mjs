import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import { ethers } from 'ethers';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '../..');
dotenv.config({ path: path.join(ROOT, 'contracts/.env') });
if (!process.env.DEPLOYER_PRIVATE_KEY) dotenv.config({ path: path.join(ROOT, '.env') });
if (!process.env.DEPLOYER_PRIVATE_KEY) dotenv.config({ path: 'D:/Hackathon-BNB-Zama/contracts/.env' });

async function main() {
  const key = process.env.DEPLOYER_PRIVATE_KEY;
  if (!key) throw new Error('Missing DEPLOYER_PRIVATE_KEY in contracts/.env');
  const rpcUrl = process.env.BSC_TESTNET_RPC || 'https://bsc-testnet-rpc.publicnode.com';
  const provider = new ethers.JsonRpcProvider(rpcUrl);
  const deployer = new ethers.Wallet(key, provider);

  const balBefore = await provider.getBalance(deployer.address);
  console.log('=== GhostWireRegistry v4.0 (Dual-Exit On-Chain Enforced) — BSC Testnet Deployment ===');
  console.log('Deployer:', deployer.address, '| Balance:', ethers.formatEther(balBefore), 'tBNB');

  const art = JSON.parse(
    fs.readFileSync(path.join(ROOT, 'contracts/artifacts/contracts/GhostWireRegistry.sol/GhostWireRegistry.json'), 'utf8')
  );
  const factory = new ethers.ContractFactory(art.abi, art.bytecode, deployer);
  const reg = await factory.deploy();
  const deployTx = reg.deploymentTransaction();
  console.log('Deploy tx:', deployTx.hash);
  const rcpt = await deployTx.wait();
  const addr = await reg.getAddress();
  console.log('GhostWireRegistry v4.0 deployed:', addr, '| block:', rcpt.blockNumber, '| gasUsed:', rcpt.gasUsed.toString());

  const manifestPath = path.join(ROOT, 'deployments/bscTestnet.json');
  const prev = fs.existsSync(manifestPath) ? JSON.parse(fs.readFileSync(manifestPath, 'utf8')) : {};
  const next = {
    ...prev,
    network: 'bscTestnet',
    chainId: 97,
    version: '6.0.0',
    deployedAt: new Date().toISOString(),
    deployer: deployer.address,
    contracts: {
      ...(prev.contracts || {}),
      GhostWireRegistryV3Legacy: prev.contracts?.GhostWireRegistry || undefined,
      GhostWireRegistry: {
        address: addr,
        version: '4.0.0',
        txHash: deployTx.hash,
        blockNumber: rcpt.blockNumber,
        gasUsed: rcpt.gasUsed.toString(),
        eip712Domain: { name: 'GhostWireRegistry', version: '4', chainId: 97, verifyingContract: addr },
      },
    },
  };
  fs.writeFileSync(manifestPath, JSON.stringify(next, null, 2));
  console.log('Updated:', manifestPath);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
