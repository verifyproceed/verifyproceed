import { test } from 'node:test';
import assert from 'node:assert/strict';
import { privateKeyToAccount } from 'viem/accounts';
import { verifyTypedData } from 'viem';
import { circleWalletSigner, toCircleTypedDataJson } from '../circle-signer.mjs';

// A USDC transferWithAuthorization payload shaped like the one x402 asks a wallet to sign.
const typedData = {
  domain: { name: 'USD Coin', version: '2', chainId: 8453, verifyingContract: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913' },
  types: {
    TransferWithAuthorization: [
      { name: 'from', type: 'address' }, { name: 'to', type: 'address' },
      { name: 'value', type: 'uint256' }, { name: 'validAfter', type: 'uint256' },
      { name: 'validBefore', type: 'uint256' }, { name: 'nonce', type: 'bytes32' }
    ]
  },
  primaryType: 'TransferWithAuthorization',
  message: {
    from: '0x0000000000000000000000000000000000000001',
    to: '0x9017DE667f3835b3A7cb2D50013F65fC3d408BbE',
    value: 10000n, validAfter: 0n, validBefore: 1893456000n,
    nonce: '0x' + '11'.repeat(32)
  }
};

test('typed data JSON turns BigInt into strings and adds the EIP712Domain type', () => {
  const parsed = JSON.parse(toCircleTypedDataJson(typedData));
  assert.equal(parsed.message.value, '10000');
  assert.deepEqual(parsed.types.EIP712Domain.map(f => f.name), ['name', 'version', 'chainId', 'verifyingContract']);
});

test('the signer returns a signature that verifies for the wallet address', async () => {
  // Stand-in for Circle: a local key signs whatever JSON the signer sends, like Circle's API would.
  const account = privateKeyToAccount('0x' + '42'.repeat(32));
  const fakeCircle = {
    async signTypedData({ walletId, data }) {
      assert.equal(walletId, 'wallet-1');
      const td = JSON.parse(data);
      const { EIP712Domain, ...types } = td.types;
      const msg = { ...td.message, value: BigInt(td.message.value), validAfter: BigInt(td.message.validAfter), validBefore: BigInt(td.message.validBefore) };
      return { data: { signature: await account.signTypedData({ domain: td.domain, types, primaryType: td.primaryType, message: msg }) } };
    }
  };
  const signer = circleWalletSigner({ circle: fakeCircle, walletId: 'wallet-1', address: account.address });
  const message = { ...typedData.message, from: account.address };
  const signature = await signer.signTypedData({ ...typedData, message });
  assert.ok(await verifyTypedData({ address: account.address, ...typedData, message, signature }));
});

test('a missing signature from Circle throws instead of continuing', async () => {
  const signer = circleWalletSigner({ circle: { signTypedData: async () => ({ data: {} }) }, walletId: 'w', address: '0x0000000000000000000000000000000000000001' });
  await assert.rejects(signer.signTypedData(typedData), /did not return a signature/);
});
