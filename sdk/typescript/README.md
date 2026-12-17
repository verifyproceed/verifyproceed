# @verifyproceed/sdk

Ask [VerifyProceed](https://verifyproceed.com) Guard before your AI agent moves money on-chain. One call returns `proceed`, `wait` or `block`, with the evidence behind it.

```
npm install @verifyproceed/sdk
```

## Use it

```ts
import { VerifyProceed, guarded } from '@verifyproceed/sdk';

const vp = new VerifyProceed({ apiKey: process.env.VERIFYPROCEED_API_KEY }); // 100 free calls/month

const check = await vp.guard({
  action: 'swap',            // swap | transfer | bridge | yield_deposit | approve | mint | stake | add_liquidity | contract_call | generic
  chain: 'base',
  amount_usd: 5000,
  pair_address: '0x...',     // unlocks liquidity, pool-age and rug-pull checks
});

if (!check.proceed) {
  console.log(check.verdict, check.failure_modes);
  return;
}
```

Or wrap an action so it only runs on PROCEED:

```ts
const safeSwap = guarded(vp, swap, (args) => ({ action: 'swap', amount_usd: args.usd, pair_address: args.pair }));
const out = await safeSwap({ usd: 5000, pair: '0x...' }); // { executed: false, check } on WAIT/BLOCK
```

## Fails closed

Timeouts (15 s default), network errors, HTTP errors and responses without a valid verdict all come back as a `block` result with a `failure_modes` reason such as `verifyproceed_unreachable` or `verifyproceed_timeout`. Your agent never gets a silent green light. Pass `failClosed: false` to get exceptions instead.

## Pay per call with x402 (no API key)

Leave out `apiKey` and the SDK calls `/v1/x402/guard` ($0.001 USDC on Base). Give it a fetch that pays x402 automatically:

```ts
import { wrapFetchWithPaymentFromConfig } from '@x402/fetch';
import { ExactEvmScheme } from '@x402/evm';
import { privateKeyToAccount } from 'viem/accounts';

const account = privateKeyToAccount(process.env.AGENT_PRIVATE_KEY);
const payingFetch = wrapFetchWithPaymentFromConfig(fetch, {
  schemes: [{ network: 'eip155:8453', client: new ExactEvmScheme(account) }], // Base mainnet
});
const vp = new VerifyProceed({ fetch: payingFetch });
```

## Other calls

- `vp.oracle({ chain: 'base', assets: ['USDC'] })`: environment checks (peg, price feeds, network health, liquidity, bridge status).
- `vp.coverage()`: exactly which checks run for each action and chain, and what Guard does not cover yet.

MIT licensed.
