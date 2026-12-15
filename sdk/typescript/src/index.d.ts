export type GuardAction =
  | 'swap' | 'transfer' | 'bridge' | 'yield_deposit' | 'generic'
  | 'approve' | 'mint' | 'stake' | 'add_liquidity' | 'contract_call';

export type Verdict = 'proceed' | 'wait' | 'block';

export interface GuardInput {
  action: GuardAction;
  chain?: string;
  amount_usd?: number;
  pair_address?: string;
  stablecoin_asset_id?: string;
  rpc_url?: string;
  tx_hash?: string;
  bridge_status_url?: string;
  spender?: string;
  approval_amount?: string;
  known_safe_addresses?: string[];
  contract_address?: string;
  strict_mode?: boolean;
  context?: Record<string, unknown>;
}

export interface OracleInput {
  action?: GuardAction;
  chain?: string;
  assets?: string[];
  amount_usd?: number;
  pair_address?: string;
  bridge_status_url?: string;
}

export interface VerifyResult {
  verdict: Verdict;
  /** true only when verdict === "proceed" */
  proceed: boolean;
  confidence: number;
  risk: 'low' | 'medium' | 'high';
  expires_in: number;
  evidence: unknown;
  failure_modes: string[];
  decision?: Record<string, unknown>;
  checks?: Record<string, string>;
  reasoning?: string;
  /** set when the SDK produced the BLOCK itself (network error, timeout, payment needed) */
  detail?: string;
  status?: number;
  x402_endpoint?: string | null;
  [key: string]: unknown;
}

export interface VerifyProceedOptions {
  apiKey?: string;
  baseUrl?: string;
  fetch?: typeof fetch;
  timeoutMs?: number;
  failClosed?: boolean;
}

export declare const GUARD_ACTIONS: readonly GuardAction[];

export declare class VerifyProceed {
  constructor(opts?: VerifyProceedOptions);
  guard(input: GuardInput): Promise<VerifyResult>;
  oracle(input?: OracleInput): Promise<VerifyResult>;
  coverage(): Promise<Record<string, unknown>>;
}

export declare function guarded<A extends unknown[], R>(
  vp: VerifyProceed,
  fn: (...args: A) => Promise<R>,
  toGuardInput: (...args: A) => GuardInput
): (...args: A) => Promise<{ executed: false; check: VerifyResult } | { executed: true; check: VerifyResult; result: R }>;
