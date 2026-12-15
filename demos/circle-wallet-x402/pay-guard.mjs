// Demo: an agent with a Circle wallet buys a VerifyProceed Guard check with USDC over x402.
// Prints each step so the run can be screen-recorded for the Circle grant video.
// Run: npm run demo   (after npm run setup and funding the wallet)

import { initiateDeveloperControlledWalletsClient } from '@circle-fin/developer-controlled-wallets';
import { wrapFetchWithPaymentFromConfig, decodePaymentResponseHeader } from '@x402/fetch';
import { ExactEvmScheme } from '@x402/evm';
import { readFileSync, existsSync } from 'node:fs';
import { circleWalletSigner } from './circle-signer.mjs';

loadEnv();
const {
  CIRCLE_API_KEY, CIRCLE_ENTITY_SECRET, CIRCLE_WALLET_ID, CIRCLE_WALLET_ADDRESS,
  GUARD_URL = 'https://api.verifyproceed.com/v1/x402/guard',
  X402_NETWORK = 'eip155:8453'
} = process.env;

for (const [k, v] of Object.entries({ CIRCLE_API_KEY, CIRCLE_ENTITY_SECRET, CIRCLE_WALLET_ID, CIRCLE_WALLET_ADDRESS })) {
  if (!v) { console.error(`Missing ${k} in .env (see README).`); process.exit(1); }
}

const step = (n, text) => console.log(`\n[${n}] ${text}`);
const circle = initiateDeveloperControlledWalletsClient({ apiKey: CIRCLE_API_KEY, entitySecret: CIRCLE_ENTITY_SECRET });

const signer = circleWalletSigner({
  circle,
  walletId: CIRCLE_WALLET_ID,
  address: CIRCLE_WALLET_ADDRESS,
  log: (event) => {
    if (event === 'circle_sign_request') step(3, 'Circle wallet is signing the USDC payment authorization (key stays in Circle)...');
    if (event === 'circle_signed') console.log('    signed.');
  }
});

// Log the 402 challenge the first time the server asks for payment.
const loggingFetch = async (url, init) => {
  const res = await fetch(url, init);
  if (res.status === 402) step(2, `Guard asked for payment: HTTP 402 (x402 challenge on ${X402_NETWORK})`);
  return res;
};

const payingFetch = wrapFetchWithPaymentFromConfig(loggingFetch, {
  schemes: [{ network: X402_NETWORK, client: new ExactEvmScheme(signer) }]
});

const action = { action: 'swap', chain: 'base', amount_usd: 250, stablecoin_asset_id: 'usd-coin' };
step(1, `Agent asks VerifyProceed before acting: ${JSON.stringify(action)}`);

const res = await payingFetch(GUARD_URL, {
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify(action)
});

const paymentHeader = res.headers.get('PAYMENT-RESPONSE');
if (paymentHeader) {
  const settled = decodePaymentResponseHeader(paymentHeader);
  step(4, `Payment settled: ${settled.transaction ?? JSON.stringify(settled)}`);
}

const body = await res.json().catch(() => null);
if (!res.ok || !body?.verdict) {
  step(5, `No verdict (HTTP ${res.status}). The agent does NOT act.`);
  console.log(JSON.stringify(body, null, 2));
  process.exit(1);
}

step(5, `Verdict: ${body.verdict.toUpperCase()} (confidence ${body.confidence}, risk ${body.risk})`);
for (const e of body.evidence ?? []) console.log(`    - ${e.type}: ${e.ok ? 'pass' : 'FAIL'}`);
if (body.failure_modes?.length) console.log(`    failure_modes: ${body.failure_modes.join(', ')}`);
console.log(body.verdict === 'proceed' ? '\nAgent proceeds with the swap.' : '\nAgent stops. Nothing is executed.');

function loadEnv() {
  if (!existsSync('.env')) return;
  for (const line of readFileSync('.env', 'utf8').split('\n')) {
    const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*)\s*$/);
    if (m && !process.env[m[1]]) process.env[m[1]] = m[2];
  }
}
