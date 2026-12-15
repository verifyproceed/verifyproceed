// Turns a Circle developer-controlled wallet into the signer x402 expects:
// an object with `address` and `signTypedData()`. The private key never leaves Circle;
// x402 asks for an EIP-712 signature (USDC transferWithAuthorization) and Circle signs it.

import { getTypesForEIP712Domain } from 'viem';

/** JSON.stringify that turns BigInt values (amounts, timestamps) into decimal strings. */
export function toCircleTypedDataJson({ domain, types, primaryType, message }) {
  const withDomainType = types.EIP712Domain
    ? types
    : { EIP712Domain: getTypesForEIP712Domain({ domain }), ...types };
  return JSON.stringify(
    { domain, types: withDomainType, primaryType, message },
    (_k, v) => (typeof v === 'bigint' ? v.toString() : v)
  );
}

/**
 * @param {object} opts
 * @param {import('@circle-fin/developer-controlled-wallets').CircleDeveloperControlledWalletsClient} opts.circle
 * @param {string} opts.walletId  Circle wallet id (must be an EOA wallet)
 * @param {`0x${string}`} opts.address  the wallet's on-chain address
 * @param {(event: string, detail?: object) => void} [opts.log]
 */
export function circleWalletSigner({ circle, walletId, address, log = () => {} }) {
  if (!walletId || !address) throw new Error('circleWalletSigner: walletId and address are required');
  return {
    address,
    async signTypedData(typedData) {
      log('circle_sign_request', { primaryType: typedData.primaryType });
      const res = await circle.signTypedData({
        walletId,
        data: toCircleTypedDataJson(typedData),
        memo: 'VerifyProceed Guard check (x402)'
      });
      const signature = res?.data?.signature;
      if (!signature || !signature.startsWith('0x')) {
        throw new Error('Circle did not return a signature');
      }
      log('circle_signed');
      return signature;
    }
  };
}
