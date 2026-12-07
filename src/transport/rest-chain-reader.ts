import { stringToU64, restHash32, base64ToBytes, bytesToBase64 } from '../codec/wire';
import { TrueOpenError } from '../errors/errors';
import type { ChainReader } from './chain-client';
import type { StreamStateView, ChainTaskSnapshot, InferReceiptView } from '../types/node';
import type { SessionFunder, SessionRefundTarget } from '../session/isolated-session';
import { canonicalAccountAddressBytes } from '../codec/address';
import { strictHash32 } from '../codec/hash32';
import { isZero32, validateCanonicalFrBytes } from '../shield/poseidon';
import { SETTLEMENT_ITEM_KINDS } from './settlement-items';
import type { SettlementItem, SettlementItemKind, SettlementPlanAmounts, TaskSettlementView } from './settlement-items';

/** Minimal fetch abstraction, portable across runtimes and easy to mock. */
export interface FetchResponse {
  readonly ok: boolean;
  readonly status: number;
  json(): Promise<unknown>;
}
export type FetchLike = (url: string) => Promise<FetchResponse>;

/** The platform `fetch`, bound so it keeps working when passed around; throws where there is none. */
export function platformFetch(): FetchLike {
  const f = (globalThis as { fetch?: unknown }).fetch;
  if (typeof f !== 'function') {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_FETCH_UNAVAILABLE', 'no global fetch on this platform: pass `fetch` to the reader');
  }
  return (f as (url: string) => Promise<FetchResponse>).bind(globalThis);
}

/**
 * How often a read is retried before it gives up.
 *
 * These are GETs on a chain's REST gateway, so a repeat is free of side effects
 * and the only question is whether the failure can plausibly differ next time.
 * Both readers already answer that on every error they raise -- see
 * `withQueryRetry`, which honours that existing classification instead of
 * inventing a second one.
 */
export interface QueryRetryPolicy {
  /** Total attempts, first one included. 1 disables retrying. */
  readonly attempts: number;
  /** Delay before the second attempt; doubles for each one after. */
  readonly baseDelayMs: number;
  /** Injectable so tests do not spend real time asleep. */
  readonly sleep?: (ms: number) => Promise<void>;
}

/**
 * Three attempts, 200ms then 400ms.
 *
 * Sized for a dropped keep-alive connection, which is what actually happens: a
 * pooled socket the server has already closed fails instantly, and the retry
 * opens a fresh one. Anything that needs longer than ~600ms to recover is a
 * real outage, and reporting that promptly beats hiding it behind a long
 * internal wait -- the caller is usually a poll loop that will be back shortly.
 */
export const DEFAULT_QUERY_RETRY: QueryRetryPolicy = { attempts: 3, baseDelayMs: 200 };

const realSleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

/**
 * Runs a read, retrying only the failures the reader itself marked retriable --
 * a dropped connection or a 5xx. A 404, a malformed body or any other 4xx is
 * final: repeating those only turns one clear error into three identical ones.
 *
 * The last failure is rethrown untouched, so the caller still sees the original
 * error and its `cause` chain rather than a wrapper describing the retrying.
 */
export async function withQueryRetry<T>(
  policy: QueryRetryPolicy,
  run: () => Promise<T>,
): Promise<T> {
  const attempts = Math.max(1, policy.attempts);
  const sleep = policy.sleep ?? realSleep;
  for (let attempt = 0; ; attempt++) {
    try {
      return await run();
    } catch (e) {
      const retriable = e instanceof TrueOpenError && e.retriable;
      if (!retriable || attempt >= attempts - 1) throw e;
      await sleep(policy.baseDelayMs * 2 ** attempt);
    }
  }
}

export interface RestChainReaderOptions {
  /** gRPC-gateway REST root, e.g. http://localhost:1317 */
  readonly baseUrl: string;
  /** Defaults to the platform `fetch` (Node 18+, browsers); required where there is none. */
  readonly fetch?: FetchLike;
  /** Overrides DEFAULT_QUERY_RETRY; pass `{ attempts: 1 }` to opt out. */
  readonly retry?: Partial<QueryRetryPolicy>;
}

const SESSION_STATUS = new Set(['ACTIVE', 'IDLE', 'CLOSED']);

/**
 * Reads the chain via the node's gRPC-gateway REST/JSON API (task.v1.Query).
 *
 * Two quirks of the actual protojson shape have to be accounted for (verified
 * against a live devnet, not assumed):
 *   1. **Only uint64/int64 are quoted**. uint32 fields (e.g.
 *      open_pending_count) still arrive as a bare JSON number, so every
 *      numeric field goes through u64Field, which accepts both string and
 *      number.
 *   2. **Enums come back with their full name**, e.g. `SESSION_STATUS_IDLE`,
 *      not the bare short name, so enum
 *      fields go through enumField, which strips the proto prefix first.
 * Field names are tolerant of both forms: snake_case (the gateway default) is
 * tried first, falling back to camelCase (the proto3 JSON default).
 */
export class RestChainReader implements ChainReader {
  private readonly baseUrl: string;
  private readonly fetch: FetchLike;
  private readonly retry: QueryRetryPolicy;

  constructor(opts: RestChainReaderOptions) {
    this.baseUrl = opts.baseUrl.replace(/\/+$/, '');
    this.fetch = opts.fetch ?? platformFetch();
    this.retry = { ...DEFAULT_QUERY_RETRY, ...opts.retry };
  }

  async querySession(sessionId: string): Promise<StreamStateView> {
    const body = await this.getJson(`/TrueOpen/task/v1/session/${encodeURIComponent(sessionId)}`);
    const s = body['session'];
    if (typeof s !== 'object' || s === null) throw malformed('session object');
    return { ...toStreamState(s as Record<string, unknown>), ...sessionFrozenParams(body) };
  }

  async querySessionNonce(address: string): Promise<{ nextSessionNonce: bigint }> {
    const body = await this.getJson(`/TrueOpen/task/v1/session_nonce/${encodeURIComponent(address)}`);
    return { nextSessionNonce: u64Field(body, 'next_session_nonce') };
  }

  /**
   * On-chain task snapshot. Must be read before retrieval to get
   * accepted_task_hash and winner_worker -- the former is the first field of
   * TaskDataObjectRefV1, and the latter determines whose signature the
   * streamed frames should be verified against.
   *
   * winnerWorker is "" for both pending shapes below. That is a state to poll
   * on, not a malformed response, so callers wait for it rather than failing on
   * the first read.
   *
   * A Task is pending in two distinct shapes, and both reach this method:
   *   - before it entered assignment, the whole `assignment` view is absent;
   *   - once assigned but before a winner is drawn, `assignment` is present
   *     and `winner_worker` is absent.
   *
   * After cleanup compaction the chain returns the `terminal` arm instead
   * (TaskTerminalSummaryState); it is mapped, not treated as malformed.
   */
  async queryTask(taskId: string): Promise<ChainTaskSnapshot> {
    const body = await this.getJson(`/TrueOpen/task/v1/task/${encodeURIComponent(taskId)}`);
    const view = obj(body, 'task');
    const terminal = optObj(view, 'terminal');
    if (terminal !== undefined) {
      // The summary carries no input hash, receipt status or assignment status. Leaving
      // them undefined rather than "" is what keeps a caller written against the active
      // arm from reading a compacted task as a silently empty one.
      return {
        view: 'terminal',
        ...(pendingField(terminal, 'dispatch_ticket_hash') !== '' ? { dispatchTicketHash: hash32Field(terminal, 'dispatch_ticket_hash') } : {}),
        terminalPhase: enumField(terminal, 'terminal_phase', 'TASK_PHASE_'),
        taskId: hash32Field(terminal, 'task_id'),
        acceptedTaskHash: hash32Field(terminal, 'task_hash'),
        winnerWorker: pendingField(terminal, 'winner_worker'),
        modelId: hash32Field(terminal, 'model_id'),
        profileVersion: u64Field(terminal, 'profile_version'),
        orderSequence: u64Field(terminal, 'order_sequence'),
      };
    }
    const active = obj(view, 'active');
    const core = obj(active, 'core');
    // TaskActiveBundleV1 marks core `(gogoproto.nullable) = false` but leaves
    // assignment nullable: "assignment appears once the Task entered
    // assignment" (wire task/v1/query_task.proto). Before that the gateway
    // sends JSON null, which is the first state every poll after submitOrder
    // observes.
    const assignment = optObj(active, 'assignment');
    return {
      view: 'active',
      ...(assignment !== undefined && pendingField(assignment, 'dispatch_ticket_hash') !== '' ? { dispatchTicketHash: hash32Field(assignment, 'dispatch_ticket_hash') } : {}),
      // task_id is carried by the assignment view, so it is unavailable until
      // assignment exists. The caller already knows which id it asked for.
      taskId: assignment === undefined ? taskId : hash32Field(assignment, 'task_id'),
      acceptedTaskHash: hash32Field(core, 'accepted_task_hash'),
      acceptedInputHash: hash32Field(core, 'accepted_input_hash'),
      // winner_worker is declared `optional` (explicit presence) and the three
      // winner fields are present together or absent together, so a pending
      // assignment never reports a default winner.
      winnerWorker: assignment === undefined ? '' : pendingField(assignment, 'winner_worker'),
      ...optEnumField(core, 'task_phase', 'TASK_PHASE_', 'taskPhase'),
      receiptStatus: enumField(core, 'receipt_status', 'RECEIPT_STATUS_'),
      assignmentStatus: enumField(core, 'assignment_status', 'ASSIGNMENT_STATUS_'),
      // model_id is a Hash32 as of TaskOrderV3, so it goes through the same decoder
      // hub.v1's reader uses (as does every other Hash32 here) -- otherwise
      // ChainTaskSnapshot.modelId and ProfileInfo.modelId could disagree on hex vs base64
      // and never compare equal.
      modelId: hash32Field(core, 'model_id'),
      profileVersion: u64Field(core, 'profile_version'),
      orderSequence: u64Field(core, 'order_sequence'),
    };
  }

  /**
   * On-chain InferReceipt. When the Worker hasn't submitted yet, the chain
   * returns "infer receipt not found", which is translated to undefined here
   * -- "not yet available" and "query failed" are different things, and
   * callers typically need to poll.
   */
  async queryInferReceipt(taskId: string): Promise<InferReceiptView | undefined> {
    let body: Record<string, unknown>;
    try {
      body = await this.getJson(`/TrueOpen/task/v1/task/${encodeURIComponent(taskId)}/infer_receipt`);
    } catch (e) {
      if (e instanceof TrueOpenError && e.code === 'CHAIN_QUERY_NOT_FOUND') return undefined;
      throw e;
    }
    const r = obj(body, 'receipt');
    return {
      taskId: hash32Field(r, 'task_id'),
      winnerWorker: field(r, 'winner_worker'),
      inferReceiptHash: hash32Field(r, 'infer_receipt_hash'),
      outputHash: hash32Field(r, 'output_hash'),
      outputSizeBytes: u64Field(r, 'output_size_bytes'),
      outputLeafCount: u64Field(r, 'output_leaf_count'),
      // protojson omits a zero count.
      generatedTokenCount: raw(r, 'generated_token_count') === undefined ? 0n : u64Field(r, 'generated_token_count'),
    };
  }

  /**
   * The task's frozen Task Builder selection (task.v1 TaskBuilders), in rank order. These are the
   * Builders that hold the task's data, so output retrieval asks them and no others. Empty once
   * the selection body is pruned.
   */
  /**
   * QuerySettlement: the committed plan and its SettlementItemV1 list (wire #66). Served until the
   * task is compacted (then CHAIN_QUERY_NOT_FOUND; the record is EventTaskSettled.items). Before
   * settlement it is not found either. On a node before fee rule 3 the new fields are absent and
   * read as zero, and there are no items.
   */
  async querySettlement(taskId: string): Promise<TaskSettlementView> {
    const body = await this.getJson(`/TrueOpen/task/v1/task/${encodeURIComponent(taskId)}/settlement`);
    const state = obj(body, 'settlement');
    const plan = obj(body, 'plan');
    const list = (o: Record<string, unknown>, key: string): Record<string, unknown>[] => {
      const v = raw(o, key);
      if (v === undefined || v === null) return [];
      if (!Array.isArray(v)) throw malformed(`field ${key}`);
      return v.map((x, i) => {
        if (typeof x !== 'object' || x === null) throw malformed(`field ${key}[${i}]`);
        return x as Record<string, unknown>;
      });
    };
    const u32 = (o: Record<string, unknown>, key: string): number => {
      const v = raw(o, key);
      if (v === undefined || v === null) return 0;
      const n = u64Field(o, key);
      if (n > 0xffff_ffffn) throw malformed(`field ${key}`);
      return Number(n);
    };
    const planAmounts: SettlementPlanAmounts = {
      feeRuleVersion: u64Field(plan, 'fee_rule_version'),
      workerGross: amountField(plan, 'worker_gross'),
      workerMaintenance: amountField(plan, 'worker_maintenance'),
      workerNet: amountField(plan, 'worker_net'),
      workerVerifyShareGross: amountField(plan, 'worker_verify_share_gross'),
      workerVerifyShareMaintenance: amountField(plan, 'worker_verify_share_maintenance'),
      verifierPayouts: list(plan, 'verifier_payouts').map((p) => ({ operatorAddress: field(p, 'operator_address'), net: amountField(p, 'net') })),
      gasReimbursements: list(plan, 'gas_reimbursements').map((g) => ({ feePayer: field(g, 'fee_payer'), reimbursedAmount: amountField(g, 'reimbursed_amount') })),
      maintenanceFee: amountField(plan, 'maintenance_fee'),
      unpaidSeatTotal: amountField(plan, 'unpaid_seat_total'),
      routingFeeBps: u32(plan, 'routing_fee_bps'),
      routingFeePayee: pendingField(plan, 'routing_fee_payee'),
      routingFee: amountField(plan, 'routing_fee'),
      modelRevenueBps: u32(plan, 'model_revenue_bps'),
      modelRevenuePayee: pendingField(plan, 'model_revenue_payee'),
      modelRevenue: amountField(plan, 'model_revenue'),
      refundAmount: amountField(plan, 'refund_amount'),
      originalReservedAmount: amountField(plan, 'original_reserved_amount'),
    };
    const items: SettlementItem[] = list(body, 'items').map((it, i) => {
      const kind = enumField(it, 'kind', 'SETTLEMENT_ITEM_KIND_V1_');
      if (!(SETTLEMENT_ITEM_KINDS as readonly string[]).includes(kind)) throw malformed(`field items[${i}].kind ${kind}`);
      const beneficiary = pendingField(it, 'beneficiary');
      const held = raw(it, 'held_for_batch');
      if (held !== undefined && held !== null && typeof held !== 'boolean') throw malformed(`field items[${i}].held_for_batch`);
      return {
        kind: kind as SettlementItemKind,
        ...(beneficiary !== '' ? { beneficiary } : {}),
        amount: amountField(it, 'amount'),
        heldForBatch: held === true,
      };
    });
    const held = raw(state, 'worker_net_held_for_batch');
    return {
      taskId: hash32Field(plan, 'task_id'),
      plan: planAmounts,
      items,
      workerOperatorAddress: pendingField(state, 'worker_operator_address'),
      workerNetHeldForBatch: held === true,
    };
  }

  async queryTaskBuilders(taskId: string): Promise<string[]> {
    const body = await this.getJson(`/TrueOpen/task/v1/task/${encodeURIComponent(taskId)}/builders`);
    const list = raw(obj(body, 'selection'), 'selected_task_builders') ?? [];
    if (!Array.isArray(list) || list.some((a) => typeof a !== 'string')) throw malformed('field selected_task_builders');
    return list as string[];
  }

  private async getJson(path: string): Promise<Record<string, unknown>> {
    return withQueryRetry(this.retry, () => this.getJsonOnce(path));
  }

  private async getJsonOnce(path: string): Promise<Record<string, unknown>> {
    return fetchChainJson(this.fetch, `${this.baseUrl}${path}`);
  }
}

/**
 * One GET against a chain REST gateway, classified the way every reader here reports it:
 * a dropped connection or a 5xx is CHAIN_QUERY_UNAVAILABLE / CHAIN_QUERY_HTTP_5xx (retriable),
 * a 404 is CHAIN_QUERY_NOT_FOUND, a body that is not a JSON object is CHAIN_QUERY_MALFORMED.
 * A fetch aborted through `signal` is rethrown as is, so withQueryRetry does not repeat it.
 */
export async function fetchChainJson(
  fetch: (url: string, init?: { readonly signal?: AbortSignal }) => Promise<FetchResponse>,
  url: string,
  signal?: AbortSignal,
): Promise<Record<string, unknown>> {
  let res: FetchResponse;
  try {
    res = await (signal !== undefined ? fetch(url, { signal }) : fetch(url));
  } catch (e) {
    if (signal?.aborted === true) throw e;
    throw new TrueOpenError('CHAIN_REJECT', 'CHAIN_QUERY_UNAVAILABLE', `chain query failed: ${url}`, {
      retriable: true,
      cause: e,
    });
  }
  if (!res.ok) {
    const notFound = res.status === 404;
    throw new TrueOpenError(
      'CHAIN_REJECT',
      notFound ? 'CHAIN_QUERY_NOT_FOUND' : `CHAIN_QUERY_HTTP_${res.status}`,
      `chain query ${url} -> HTTP ${res.status}`,
      { retriable: res.status >= 500 },
    );
  }
  let body: unknown;
  try {
    body = await res.json();
  } catch (e) {
    if (signal?.aborted === true) throw e;
    // The headers arrived and the body did not. A connection dropped mid-body
    // fails here rather than at fetch(), so it is the same transient fault one
    // step later and is classified the same way.
    throw new TrueOpenError('CHAIN_REJECT', 'CHAIN_QUERY_UNAVAILABLE', `chain query body failed: ${url}`, {
      retriable: true,
      cause: e,
    });
  }
  if (typeof body !== 'object' || body === null) {
    throw malformed('response object');
  }
  return body as Record<string, unknown>;
}

function toStreamState(s: Record<string, unknown>): StreamStateView {
  const status = enumField(s, 'status', 'SESSION_STATUS_');
  if (!SESSION_STATUS.has(status)) throw malformed(`session status=${status}`);
  return {
    sessionId: hash32Field(s, 'session_id'),
    owner: field(s, 'owner_user_address'),
    ...sessionFundingFields(s),
    ...(typeof s.bound_builder === 'string' ? { boundBuilder: s.bound_builder } : {}),
    nextExpectedSequence: u64Field(s, 'next_expected_sequence'),
    lastActiveHeight: u64Field(s, 'last_active_height'),
    // uint32: protojson leaves it unquoted; verified to arrive as a bare number.
    openPendingCount: u64Field(s, 'open_pending_count'),
    status: status as 'ACTIVE' | 'IDLE' | 'CLOSED',
    ...optSessionKey(s),
    sessionKeyExpiryHeight: optU64Field(s, 'session_key_expiry_height'),
    sessionKeySpendCap: amountField(s, 'session_key_spend_cap'),
    sessionKeySpent: amountField(s, 'session_key_spent'),
    sessionKeySetHeight: optU64Field(s, 'session_key_set_height'),
    ...optIsolatedSessionFields(s),
  };
}

/** Parses optional StreamState.funder and StreamState.refund_target on isolated sessions. */
export function parseSessionFunderJson(value: Record<string, unknown>): SessionFunder {
  const kind = enumField(value, 'kind', 'SESSION_FUNDER_KIND_V1_');
  if (kind === 'ACCOUNT') {
    const accountAddress = field(value, 'account_address');
    try {
      canonicalAccountAddressBytes('funder.account_address', accountAddress);
    } catch {
      throw malformed('funder.account_address');
    }
    return { kind: 'ACCOUNT', accountAddress };
  }
  if (kind === 'SHIELD_POOL') {
    const account = raw(value, 'account_address');
    if (account !== undefined && account !== null && account !== '') {
      throw malformed('funder.account_address must be empty for SHIELD_POOL');
    }
    return { kind: 'SHIELD_POOL' };
  }
  throw malformed(`funder.kind=${kind}`);
}

/**
 * Parses SessionRefundTargetV1 JSON from REST responses.
 * Rejects malformed or short HASH32 note commitments (must be 32 bytes).
 */
export function parseSessionRefundTargetJson(value: Record<string, unknown>): SessionRefundTarget {
  const kind = enumField(value, 'kind', 'SESSION_REFUND_KIND_V1_');
  const acctRaw = raw(value, 'account_address');
  const noteRaw = raw(value, 'note_commitment');
  if (kind === 'ACCOUNT') {
    if (noteRaw !== undefined && noteRaw !== null && noteRaw !== '') {
      throw malformed('refund_target.note_commitment must be absent for ACCOUNT');
    }
    const accountAddress = field(value, 'account_address');
    try {
      canonicalAccountAddressBytes('refund_target.account_address', accountAddress);
    } catch {
      throw malformed('refund_target.account_address');
    }
    return { kind: 'ACCOUNT', accountAddress };
  }
  if (kind === 'SHIELD_NOTE') {
    if (acctRaw !== undefined && acctRaw !== null && acctRaw !== '') {
      throw malformed('refund_target.account_address must be absent for SHIELD_NOTE');
    }
    const noteCommitment = hash32Field(value, 'note_commitment');
    if (noteCommitment === '') throw malformed('refund_target.note_commitment');
    try {
      const rawBytes = strictHash32('refund_target.note_commitment', noteCommitment);
      validateCanonicalFrBytes(rawBytes);
      if (isZero32(rawBytes)) throw new Error('zero');
    } catch {
      throw malformed('refund_target.note_commitment must be a nonzero canonical BN254 Fr scalar');
    }
    return { kind: 'SHIELD_NOTE', noteCommitment };
  }
  throw malformed(`refund_target.kind=${kind}`);
}

function optIsolatedSessionFields(s: Record<string, unknown>): Partial<Pick<StreamStateView, 'funder' | 'refundTarget'>> {
  const out: { funder?: SessionFunder; refundTarget?: SessionRefundTarget } = {};
  const funder = optObj(s, 'funder');
  if (funder !== undefined) out.funder = parseSessionFunderJson(funder);
  const refundTarget = optObj(s, 'refund_target');
  if (refundTarget !== undefined) out.refundTarget = parseSessionRefundTargetJson(refundTarget);
  return out;
}

/** session_key is ProtoJSON Base64; absent/null = no key, present must be exactly 20 bytes. */
function optSessionKey(s: Record<string, unknown>): { sessionKey?: Uint8Array } {
  const v = raw(s, 'session_key');
  if (v === undefined || v === null) return {};
  if (typeof v !== 'string') throw malformed('field session_key');
  let key: Uint8Array;
  try {
    key = base64ToBytes(v);
  } catch {
    throw malformed('field session_key');
  }
  if (key.length !== 20) throw malformed(`field session_key (${key.length} bytes)`);
  return { sessionKey: key };
}

/** u64 that older nodes may not send: absent reads as 0n. */
function optU64Field(o: Record<string, unknown>, snakeKey: string): bigint {
  const v = raw(o, snakeKey);
  if (v === undefined || v === null) return 0n;
  return u64Field(o, snakeKey);
}

/** shared.v1.Amount `{atomic_units}`; an absent object (or absent atomic_units) reads as "0". */
function amountField(o: Record<string, unknown>, snakeKey: string): string {
  const a = optObj(o, snakeKey);
  if (a === undefined) return '0';
  const v = raw(a, 'atomic_units');
  if (v === undefined || v === null) return '0';
  if (typeof v !== 'string' || !/^(0|[1-9][0-9]*)$/.test(v)) throw malformed(`field ${snakeKey}.atomic_units`);
  return v;
}

/** Reads the raw value, preferring snake_case and falling back to camelCase. */
export function raw(o: Record<string, unknown>, snakeKey: string): unknown {
  const camel = snakeKey.replace(/_([a-z])/g, (_m, c: string) => c.toUpperCase());
  return o[snakeKey] ?? o[camel];
}

/** Reads a nested object field. */
export function obj(o: Record<string, unknown>, snakeKey: string): Record<string, unknown> {
  const v = raw(o, snakeKey);
  if (typeof v !== 'object' || v === null || Array.isArray(v)) throw malformed(`object ${snakeKey}`);
  return v as Record<string, unknown>;
}

/**
 * Reads a sub-message the contract declares nullable, where absent is a state
 * the caller polls on rather than a broken response. Absent reads as undefined;
 * a present value of the wrong type is still malformed.
 *
 * Only for fields that are actually nullable in the proto -- a sub-message
 * marked `(gogoproto.nullable) = false` is always sent, so reading it through
 * here would hide a genuinely broken response.
 */
export function optObj(o: Record<string, unknown>, snakeKey: string): Record<string, unknown> | undefined {
  const v = raw(o, snakeKey);
  if (v === undefined || v === null) return undefined;
  if (typeof v !== 'object' || Array.isArray(v)) throw malformed(`object ${snakeKey}`);
  return v as Record<string, unknown>;
}

/** Reads a string field, preferring snake_case and falling back to camelCase. */
export function field(o: Record<string, unknown>, snakeKey: string): string {
  const v = raw(o, snakeKey);
  if (typeof v !== 'string') {
    throw malformed(`field ${snakeKey}`);
  }
  return v;
}

/** Hash32 field -> canonical `0x` + 64 lowercase hex, accepting the gateway's 0x hex or base64. */
export function hash32Field(o: Record<string, unknown>, snakeKey: string): string {
  const v = field(o, snakeKey);
  if (v === '') return '';
  try {
    return restHash32(v);
  } catch {
    throw malformed(`field ${snakeKey}`);
  }
}

/**
 * Reads a string field the contract declares with explicit presence (proto3
 * `optional`). Absent reads as ""; a present value of the wrong type is still
 * malformed, because that is a broken response rather than an unset one.
 *
 * Note what does *not* make a field absent: the REST gateway runs with
 * EmitDefaults (cosmos-sdk server/api), so an implicit-presence field sitting
 * at its zero value is still sent as "" / "0" / 0. Only explicit presence
 * produces a missing key, so only `optional` fields belong here -- reading an
 * implicit-presence field through this helper would turn a broken response
 * into a silent default.
 */
function pendingField(o: Record<string, unknown>, snakeKey: string): string {
  const v = raw(o, snakeKey);
  if (v === undefined || v === null) return '';
  if (typeof v !== 'string') {
    throw malformed(`field ${snakeKey}`);
  }
  return v;
}

/**
 * Reads an unsigned integer field. Accepts both string and number: protojson
 * only quotes 64-bit integers, while uint32/int32 arrive as a bare JSON
 * number, and both forms can coexist in the same message. A number must be a
 * safe, non-negative integer, or it's treated as malformed -- silent
 * truncation is harder to debug than an error.
 */
export function u64Field(o: Record<string, unknown>, snakeKey: string): bigint {
  const v = raw(o, snakeKey);
  if (typeof v === 'string') return stringToU64(v);
  if (typeof v === 'number') {
    if (!Number.isSafeInteger(v) || v < 0) throw malformed(`field ${snakeKey}=${v}`);
    return BigInt(v);
  }
  throw malformed(`field ${snakeKey}`);
}

/**
 * Reads an enum field and strips the proto prefix: the gateway returns the
 * full name (`SESSION_STATUS_IDLE`), while the SDK types use the short name
 * (`IDLE`). If it's already a short name, it's returned as-is, for
 * compatibility with hand-written fixtures and future gateway config changes.
 */
export function enumField(o: Record<string, unknown>, snakeKey: string, prefix: string): string {
  const v = field(o, snakeKey);
  return v.startsWith(prefix) ? v.slice(prefix.length) : v;
}

/** Like enumField, but an absent field yields no property instead of a malformed error. */
function optEnumField<K extends string>(
  o: Record<string, unknown>,
  snakeKey: string,
  prefix: string,
  as: K,
): Partial<Record<K, string>> {
  if (raw(o, snakeKey) === undefined) return {};
  return { [as]: enumField(o, snakeKey, prefix) } as Partial<Record<K, string>>;
}

export function malformed(what: string): TrueOpenError {
  return new TrueOpenError('CHAIN_REJECT', 'CHAIN_QUERY_MALFORMED', `chain query returned malformed ${what}`);
}

/**
 * QuerySessionResponse.params / params_version: the parameters frozen for this Session's
 * lifecycle (wire #49). Only the dispatch clocks the SDK checks are read. Absent on a node that
 * predates them, and then left undefined: current parameters must not stand in for a missing
 * historical body.
 */
function sessionFrozenParams(body: Record<string, unknown>): Partial<StreamStateView> {
  const params = optObj(body, 'params');
  if (params === undefined) return {};
  const dispatch = obj(params, 'dispatch');
  return {
    frozenParams: {
      maxOrderLifetimeBlocks: u64Field(dispatch, 'max_order_lifetime_blocks'),
      recordDeadlineBlocks: u64Field(dispatch, 'record_deadline_blocks'),
    },
    ...(raw(body, 'params_version') !== undefined ? { paramsVersion: u64Field(body, 'params_version') } : {}),
  };
}

/** Phase 1 funding, binding and pending-change fields (the session key itself is read by toStreamState). */
function sessionFundingFields(s: Record<string, unknown>): Partial<StreamStateView> {
  const result: Record<string, unknown> = {};
  for (const [wire, name] of [['balance', 'balance'], ['frozen_total', 'frozenTotal'], ['pending_withdraw_amount', 'pendingWithdrawAmount']]) {
    const value = raw(s, wire!);
    if (value !== undefined) {
      if (!value || typeof value !== 'object') throw malformed(`field ${wire}`);
      const amount = field(value as Record<string, unknown>, 'atomic_units');
      if (!/^(0|[1-9][0-9]*)$/.test(amount)) throw malformed(`amount ${wire}`);
      result[name!] = amount;
    }
  }
  for (const [wire, name] of [['pending_withdraw_effective_height', 'pendingWithdrawEffectiveHeight'], ['bound_change_height', 'boundChangeHeight'], ['last_record_height', 'lastRecordHeight'], ['closed_height', 'closedHeight']]) {
    if (raw(s, wire!) !== undefined) result[name!] = u64Field(s, wire!);
  }
  if (raw(s, 'pending_withdraw_kind') !== undefined) result.pendingWithdrawKind = enumField(s, 'pending_withdraw_kind', 'SESSION_WITHDRAW_KIND_V1_');
  const pending = raw(s, 'pending_takeover');
  if (pending !== undefined && pending !== null) {
    if (typeof pending !== 'object') throw malformed('pending_takeover');
    const p = pending as Record<string, unknown>;
    result.pendingTakeover = { candidateBuilder: field(p, 'candidate_builder'), orderSequence: u64Field(p, 'order_sequence'), orderTaskHash: hash32Field(p, 'order_task_hash'), registeredHeight: u64Field(p, 'registered_height'), activationHeight: u64Field(p, 'activation_height') };
  }
  const decodeKey = (value: unknown): Uint8Array => {
    if (typeof value !== 'string') throw malformed('session_key');
    const key = base64ToBytes(value);
    if (key.length !== 20 || bytesToBase64(key) !== value || key.every(b => b === 0)) throw malformed('session_key raw20');
    return key;
  };
  const keyChange = optObj(s, 'pending_session_key_change');
  if (keyChange) {
    const grant = optObj(keyChange, 'grant');
    const cap = grant ? field(obj(grant, 'spend_cap'), 'atomic_units') : undefined;
    if (cap !== undefined && !/^(0|[1-9][0-9]*)$/.test(cap)) throw malformed('pending session key cap');
    result.pendingSessionKeyChange = {
      kind: enumField(keyChange, 'kind', 'SESSION_KEY_CHANGE_KIND_V1_'), effectiveHeight: u64Field(keyChange, 'effective_height'),
      ...(grant ? { grant: { sessionKey: decodeKey(raw(grant, 'session_key')), expiryHeight: u64Field(grant, 'expiry_height'), spendCap: cap! } } : {}),
    };
  }
  return result as Partial<StreamStateView>;
}
