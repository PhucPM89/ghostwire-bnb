import { ethers } from 'hardhat';
import * as fs from 'node:fs';
import * as path from 'node:path';

async function main() {
  const [deployer] = await ethers.getSigners();
  const net = await ethers.provider.getNetwork();
  const bal = await ethers.provider.getBalance(deployer.address);
  console.log(`Deploying GhostWireRegistry on chainId=${net.chainId} from ${deployer.address} (bal=${ethers.formatEther(bal)} tBNB)`);

  const Factory = await ethers.getContractFactory('GhostWireRegistry');
  const registry = await Factory.deploy();
  const deployTx = registry.deploymentTransaction();
  await registry.waitForDeployment();
  const registryAddress = await registry.getAddress();

  const out = {
    network: 'bscTestnet',
    chainId: Number(net.chainId),
    deployer: deployer.address,
    deployedAt: new Date().toISOString(),
    contracts: {
      GhostWireRegistry: {
        address: registryAddress,
        deployTxHash: deployTx?.hash ?? '',
      },
    },
  };

  const outDir = path.resolve(__dirname, '../../deployments');
  fs.mkdirSync(outDir, { recursive: true });
  fs.writeFileSync(path.join(outDir, 'bscTestnet.json'), JSON.stringify(out, null, 2));
  console.log('DEPLOYED_REGISTRY=', registryAddress, 'TX=', deployTx?.hash);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
