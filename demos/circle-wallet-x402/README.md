# Circle wallet pays for a Guard check (x402)

An AI agent holds USDC in a **Circle developer-controlled wallet**. Before it swaps, it asks VerifyProceed Guard whether it's safe and pays 0.001 USDC for the answer over **x402**. The private key never leaves Circle: x402 asks for an EIP-712 signature (a USDC `transferWithAuthorization`), and Circle's API signs it.

```
agent ──POST /v1/x402/guard──▶ VerifyProceed
      ◀──── 402 + price ──────
      ──▶ Circle signTypedData (USDC authorization)
      ──POST + payment────────▶ VerifyProceed ──▶ facilitator settles on Base
      ◀──── verdict: proceed / wait / block
```

## Run it (PowerShell)

1. In the [Circle Developer Console](https://console.circle.com), create an API key and register an entity secret.
2. Install and configure:
   ```powershell
   cd demos\circle-wallet-x402
   npm install
   Copy-Item .env.example .env   # then fill in CIRCLE_API_KEY and CIRCLE_ENTITY_SECRET
   ```
3. Create the wallet: `npm run setup`. Paste the printed `CIRCLE_WALLET_ID` and `CIRCLE_WALLET_ADDRESS` into `.env`.
4. Send about 0.05 USDC on Base to that address. You don't need gas: the facilitator pays it.
5. Run `npm run demo`. It prints each step (request, 402, Circle signature, settlement, verdict), so you can screen-record it.

**This spends real money.** By default it pays 0.001 USDC on Base mainnet to `api.verifyproceed.com`. To test for free, run VerifyProceed locally with `X402_NETWORK=eip155:84532`, then set `CIRCLE_BLOCKCHAIN=BASE-SEPOLIA`, `X402_NETWORK=eip155:84532` and `GUARD_URL=http://localhost:8000/v1/x402/guard`.

## Arc

Circle wallets already support Arc (`ARC-TESTNET`). VerifyProceed does not accept payment on Arc yet. Arc settlement and Arc-specific checks are the deliverable of the Circle grant.

## Tests

`npm test` checks that the Circle signer produces a signature that verifies for the wallet address, using a local key in place of Circle. It needs no Circle account and no network access.
