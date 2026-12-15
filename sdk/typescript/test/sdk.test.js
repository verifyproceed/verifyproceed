import { test } from 'node:test';
import assert from 'node:assert/strict';
import { VerifyProceed, guarded } from '../src/index.js';

const reply = (status, body) => async () => ({ ok: status >= 200 && status < 300, status, json: async () => body });

test('proceed verdict sets proceed=true and sends the key', async () => {
  let seen;
  const fetch = async (url, init) => { seen = { url, init }; return reply(200, { verdict: 'proceed', confidence: 0.95, risk: 'low', expires_in: 300, evidence: [], failure_modes: [] })(); };
  const vp = new VerifyProceed({ apiKey: 'vp_test', fetch });
  const r = await vp.guard({ action: 'swap', amount_usd: 100 });
  assert.equal(r.proceed, true);
  assert.equal(seen.url, 'https://api.verifyproceed.com/v1/acp/guard');
  assert.equal(seen.init.headers.authorization, 'Bearer vp_test');
  assert.equal(JSON.parse(seen.init.body).chain, 'base');
});

test('no API key uses the paid x402 path', async () => {
  let url;
  const vp = new VerifyProceed({ fetch: async u => { url = u; return reply(200, { verdict: 'wait' })(); } });
  const r = await vp.guard({ action: 'bridge' });
  assert.equal(url, 'https://api.verifyproceed.com/v1/x402/guard');
  assert.equal(r.proceed, false);
});

test('network failure fails closed as BLOCK', async () => {
  const vp = new VerifyProceed({ apiKey: 'k', fetch: async () => { throw new Error('ECONNREFUSED'); } });
  const r = await vp.guard({ action: 'swap' });
  assert.equal(r.verdict, 'block');
  assert.deepEqual(r.failure_modes, ['verifyproceed_unreachable']);
});

test('timeout fails closed as BLOCK', async () => {
  const fetch = (url, init) => new Promise((_, rej) => init.signal.addEventListener('abort', () => { const e = new Error('aborted'); e.name = 'AbortError'; rej(e); }));
  const vp = new VerifyProceed({ apiKey: 'k', fetch, timeoutMs: 20 });
  const r = await vp.guard({ action: 'swap' });
  assert.deepEqual(r.failure_modes, ['verifyproceed_timeout']);
});

test('402 over the free limit blocks and points to x402', async () => {
  const vp = new VerifyProceed({ apiKey: 'k', fetch: reply(402, { x402_endpoint: 'https://api.verifyproceed.com/v1/x402/guard' }) });
  const r = await vp.guard({ action: 'swap' });
  assert.equal(r.verdict, 'block');
  assert.equal(r.failure_modes[0], 'payment_required');
  assert.match(r.x402_endpoint, /x402\/guard/);
});

test('garbage response blocks', async () => {
  const vp = new VerifyProceed({ apiKey: 'k', fetch: reply(200, { verdict: 'yes please' }) });
  assert.equal((await vp.guard({ action: 'swap' })).failure_modes[0], 'verifyproceed_bad_response');
});

test('invalid action blocks without a network call', async () => {
  let called = false;
  const vp = new VerifyProceed({ apiKey: 'k', fetch: async () => { called = true; } });
  const r = await vp.guard({ action: 'yolo' });
  assert.equal(r.verdict, 'block');
  assert.equal(called, false);
});

test('failClosed:false throws instead', async () => {
  const vp = new VerifyProceed({ apiKey: 'k', failClosed: false, fetch: async () => { throw new Error('down'); } });
  await assert.rejects(vp.guard({ action: 'swap' }), /verifyproceed_unreachable/);
});

test('guarded() only runs the action on PROCEED', async () => {
  let ran = 0;
  const swap = async () => { ran++; return 'tx'; };
  const ok = new VerifyProceed({ apiKey: 'k', fetch: reply(200, { verdict: 'proceed' }) });
  const no = new VerifyProceed({ apiKey: 'k', fetch: reply(200, { verdict: 'block', failure_modes: ['hard_failure'] }) });
  const a = await guarded(ok, swap, () => ({ action: 'swap' }))();
  const b = await guarded(no, swap, () => ({ action: 'swap' }))();
  assert.equal(a.executed, true);
  assert.equal(a.result, 'tx');
  assert.equal(b.executed, false);
  assert.equal(ran, 1);
});
