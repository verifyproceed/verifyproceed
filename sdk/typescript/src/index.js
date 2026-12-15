// @verifyproceed/sdk — ask Guard before your agent moves money.
//
//   import { VerifyProceed } from '@verifyproceed/sdk';
//   const vp = new VerifyProceed({ apiKey: process.env.VERIFYPROCEED_API_KEY });
//   const r = await vp.guard({ action: 'swap', chain: 'base', amount_usd: 5000, pair_address });
//   if (!r.proceed) return r;   // r.verdict is "wait" or "block", r.failure_modes says why
//
// Fails closed: a network error, timeout or bad response becomes a BLOCK result,
// never an exception your agent might swallow and carry on.

const DEFAULT_BASE_URL = 'https://api.verifyproceed.com';
const DEFAULT_TIMEOUT_MS = 15000;

export const GUARD_ACTIONS = Object.freeze([
  'swap', 'transfer', 'bridge', 'yield_deposit', 'generic',
  'approve', 'mint', 'stake', 'add_liquidity', 'contract_call'
]);

function blocked(reason, detail, extra = {}) {
  return {
    verdict: 'block',
    proceed: false,
    confidence: 0,
    risk: 'high',
    expires_in: 0,
    evidence: [],
    failure_modes: [reason],
    detail,
    ...extra
  };
}

function withProceed(body) {
  return { ...body, proceed: body.verdict === 'proceed' };
}

export class VerifyProceed {
  /**
   * @param {object} [opts]
   * @param {string} [opts.apiKey] vp_... key (100 free calls/month). Omit to pay per call with x402.
   * @param {string} [opts.baseUrl]
   * @param {typeof fetch} [opts.fetch] custom fetch, e.g. an x402-paying fetch from `wrapFetchWithPayment`
   * @param {number} [opts.timeoutMs]
   * @param {boolean} [opts.failClosed] default true: errors return a BLOCK result instead of throwing
   */
  constructor(opts = {}) {
    this.apiKey = opts.apiKey || null;
    this.baseUrl = (opts.baseUrl || DEFAULT_BASE_URL).replace(/\/$/, '');
    this.fetch = opts.fetch || globalThis.fetch;
    this.timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.failClosed = opts.failClosed !== false;
    if (typeof this.fetch !== 'function') throw new Error('VerifyProceed: no fetch available; pass opts.fetch');
  }

  /** Paid x402 paths are used when there is no API key. */
  path(kind) {
    return this.apiKey ? { guard: '/v1/acp/guard', oracle: '/v1/oracle' }[kind] : `/v1/x402/${kind}`;
  }

  async request(path, body) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const headers = { 'content-type': 'application/json' };
      if (this.apiKey) headers.authorization = `Bearer ${this.apiKey}`;
      const res = await this.fetch(this.baseUrl + path, {
        method: 'POST',
        headers,
        body: JSON.stringify(body),
        signal: controller.signal
      });
      let data = null;
      try { data = await res.json(); } catch { data = null; }

      if (res.status === 402 || res.status === 429) {
        return this.fail('payment_required', 'Free calls used up or payment needed', {
          status: res.status,
          x402_endpoint: data?.x402_endpoint ?? null,
          note: data?.note ?? null
        });
      }
      if (!res.ok) return this.fail('verifyproceed_http_error', `HTTP ${res.status}`, { status: res.status, body: data });
      if (!data || !['proceed', 'wait', 'block'].includes(data.verdict)) {
        return this.fail('verifyproceed_bad_response', 'Response had no valid verdict', { body: data });
      }
      return withProceed(data);
    } catch (err) {
      const reason = err?.name === 'AbortError' ? 'verifyproceed_timeout' : 'verifyproceed_unreachable';
      return this.fail(reason, String(err?.message || err));
    } finally {
      clearTimeout(timer);
    }
  }

  fail(reason, detail, extra) {
    if (!this.failClosed) {
      const e = new Error(`VerifyProceed: ${reason}: ${detail}`);
      e.reason = reason;
      Object.assign(e, extra);
      throw e;
    }
    return blocked(reason, detail, extra);
  }

  /**
   * Check an action before executing it.
   * @param {import('./index').GuardInput} input
   */
  async guard(input) {
    if (!input || !GUARD_ACTIONS.includes(input.action)) {
      return this.fail('invalid_input', `action must be one of: ${GUARD_ACTIONS.join(', ')}`);
    }
    return this.request(this.path('guard'), { chain: 'base', ...input });
  }

  /** Ask about the environment directly (peg, price feeds, network, liquidity, bridge). */
  async oracle(input = {}) {
    return this.request(this.path('oracle'), { chain: 'base', assets: ['USDC'], ...input });
  }

  /** What Guard and the Oracle verify, per action and chain. No key needed. */
  async coverage() {
    const res = await this.fetch(this.baseUrl + '/v1/coverage');
    if (!res.ok) throw new Error(`VerifyProceed coverage: HTTP ${res.status}`);
    return res.json();
  }
}

/**
 * Wrap any async action so it only runs on PROCEED.
 *   const safeSwap = guarded(vp, swap, args => ({ action: 'swap', amount_usd: args.usd, pair_address: args.pair }));
 */
export function guarded(vp, fn, toGuardInput) {
  return async (...args) => {
    const check = await vp.guard(toGuardInput(...args));
    if (!check.proceed) return { executed: false, check };
    return { executed: true, check, result: await fn(...args) };
  };
}
