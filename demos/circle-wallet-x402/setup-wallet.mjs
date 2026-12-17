// One-time setup: creates a wallet set and one EOA wallet, then prints its id and address.
// Run: npm run setup   (needs CIRCLE_API_KEY and CIRCLE_ENTITY_SECRET in .env)

import { initiateDeveloperControlledWalletsClient } from '@circle-fin/developer-controlled-wallets';
import { readFileSync, existsSync } from 'node:fs';

loadEnv();
const { CIRCLE_API_KEY, CIRCLE_ENTITY_SECRET, CIRCLE_BLOCKCHAIN = 'BASE' } = process.env;
if (!CIRCLE_API_KEY || !CIRCLE_ENTITY_SECRET) {
  console.error('Set CIRCLE_API_KEY and CIRCLE_ENTITY_SECRET in .env first (see README).');
  process.exit(1);
}

const circle = initiateDeveloperControlledWalletsClient({ apiKey: CIRCLE_API_KEY, entitySecret: CIRCLE_ENTITY_SECRET });

const set = await circle.createWalletSet({ name: 'VerifyProceed agent wallets' });
const walletSetId = set.data?.walletSet?.id;
const wallets = await circle.createWallets({
  walletSetId,
  blockchains: [CIRCLE_BLOCKCHAIN],
  count: 1,
  accountType: 'EOA' // x402 "exact" payments need an EOA signature
});
const w = wallets.data?.wallets?.[0];
console.log('\nWallet created. Add these to .env:\n');
console.log(`CIRCLE_WALLET_ID=${w?.id}`);
console.log(`CIRCLE_WALLET_ADDRESS=${w?.address}`);
console.log(`\nThen send a little USDC on ${CIRCLE_BLOCKCHAIN} to ${w?.address} (one Guard check costs 0.001 USDC; no gas token needed).\n`);

function loadEnv() {
  if (!existsSync('.env')) return;
  for (const line of readFileSync('.env', 'utf8').split('\n')) {
    const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*)\s*$/);
    if (m && !process.env[m[1]]) process.env[m[1]] = m[2];
  }
}
