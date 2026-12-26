import { SESSION_FUNDING_TYPE_URL, decodeDepositSession, decodeWithdrawSession } from './session-funding';
import type { CreateSessionInput, DepositSessionInput, WithdrawSessionInput } from './session-funding';
import type { EncodeObject } from '@cosmjs/proto-signing';
import type { IndexedTx, StdFee } from '@cosmjs/stargate';
import { TrueOpenError } from '../errors/errors';
import { classifyBroadcastError, isNodeStartingError, sessionTxFailureCode } from '../errors/classify';
import {
  TYPE_URL,
  encodeMsgCreateSession,
  encodeMsgCreateIsolatedSession,
  decodeMsgCreateSessionResponse,
  decodeMsgCreateIsolatedSessionResponse,
  decodeMsgCancelOrderResponse,
  decodeMsgUpdateSessionKeyResponse,
} from './task-msgs';
import type { MsgCreateIsolatedSession, MsgUpdateSessionKeyResponse } from './task-msgs';
import type {
  ChainReader,
  ChainClient,
  CreateIsolatedSessionInput,
  CreateIsolatedSessionResult,
  CreateSessionResult,
  CancelOrderInput,
  CancelOrderResult,
  UpdateSessionKeyInput,
} from './chain-client';

/**
 * SigningStargateClient satisfies this interface; extracted so a fake can be injected for
 * unit tests. Both methods are taken verbatim from its surface so that it still satisfies
 * this structurally, with no adapter.
 *
 * The pair is deliberately `broadcast, then look up` rather than the single
 * `signAndBroadcast`. `signAndBroadcast` broadcasts *and* waits for inclusion behind one
 * call, so a failure does not say which half failed, and the write path cannot be retried:
 * re-calling it re-queries the account sequence and signs a **new** transaction, which
 * genuinely double-submits if the first one landed after all. What that costs differs per
 * message -- a duplicate `MsgCancelOrder` is rejected by the sequence that the first one
 * advanced, and a duplicate `MsgCreateSession` wastes a fee and leaves a stray session.
 */
export interface TxBroadcaster {
  /**
   * Broadcasts without waiting and returns the transaction hash. Called once, and again only
   * after a refusal by a node that has just started (StartupRetryPolicy).
   */
  signAndBroadcastSync(
    signerAddress: string,
    messages: readonly EncodeObject[],
    fee: StdFee | 'auto',
    memo?: string,
  ): Promise<string>;
  /** Looks up a broadcast transaction; null while it is still only in the mempool. */
  getTx(id: string): Promise<IndexedTx | null>;
  /** The broadcaster sends the same signed bytes again by itself (sendUntilStarted), so it is not called again. */
  readonly resendsWhileStarting?: boolean;
}

/**
 * How often a transaction is sent again when the node says it has just started and takes
 * transactions after its next block. Nothing was accepted, so this cannot submit twice. No other
 * failure of a broadcast is repeated.
 */
export interface StartupRetryPolicy {
  /** Total broadcasts, the first one included. */
  readonly attempts: number;
  /** Wait before the second broadcast, about one block; doubled each time. */
  readonly delayMs: number;
  /** Injectable so tests do not spend real time asleep. */
  readonly sleep?: (ms: number) => Promise<void>;
}

/** Waits 1.5, 3 and 6 s. */
export const DEFAULT_STARTUP_RETRY: StartupRetryPolicy = { attempts: 4, delayMs: 1500 };

/** Runs `send` again while the node answers that it has just started; any other error is thrown at once. */
export async function sendUntilStarted<T>(send: () => Promise<T>, policy: StartupRetryPolicy = DEFAULT_STARTUP_RETRY): Promise<T> {
  const sleep = policy.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  for (let attempt = 1; ; attempt += 1) {
    try {
      return await send();
    } catch (e) {
      if (attempt >= policy.attempts || !isNodeStartingError(e)) throw e;
    }
    await sleep(policy.delayMs * 2 ** (attempt - 1));
  }
}

/**
 * How long to keep asking the chain whether an already-broadcast transaction landed.
 *
 * This is not the read-path retry policy. That one retries a request that failed; this one
 * repeats a request that *succeeded* and truthfully answered "not yet". The transaction is
 * already in flight either way, so waiting longer is free and giving up early is not: it
 * reports failure for something that may be one block from inclusion.
 */
export interface TxInclusionPolicy {
  /** Total lookups, the first one included. */
  readonly attempts: number;
  /** Gap between lookups. Fixed, not exponential -- blocks arrive at a steady rate. */
  readonly intervalMs: number;
  /** Injectable so tests do not spend real time asleep. */
  readonly sleep?: (ms: number) => Promise<void>;
}

/** ~60s at devnet's ~5s blocks, which is about a dozen blocks of margin. */
export const DEFAULT_TX_INCLUSION: TxInclusionPolicy = { attempts: 30, intervalMs: 2000 };

export interface CosmjsChainWriterOptions {
  readonly broadcaster: TxBroadcaster;
  readonly signerAddress: string;
  readonly fee: StdFee | 'auto';
  readonly memo?: string;
  /** Defaults to DEFAULT_TX_INCLUSION. */
  readonly inclusion?: TxInclusionPolicy;
  /** Defaults to DEFAULT_STARTUP_RETRY; not used by a broadcaster with resendsWhileStarting. */
  readonly startupRetry?: StartupRetryPolicy;
}

/**
 * Broadcasts task user tx via CosmJS (implements the write side of ChainClient).
 * Authorization is the Cosmos account signature alone; neither Msg carries a detached
 * signature. The broadcast path needs a real signer and node, so it's covered by
 * integration tests; Msg construction and response decoding are unit tested with an
 * injected TxBroadcaster.
 */
export class CosmjsChainWriter {
  constructor(private readonly opts: CosmjsChainWriterOptions) {}

  /**
   * Broadcasts once, then waits for inclusion by hash.
   *
   * The split is what makes the wait resumable. `signAndBroadcastSync` is called exactly
   * once and is not retried -- a dropped socket there leaves the outcome genuinely
   * unknown, and re-broadcasting would sign a second transaction. The one exception is a node
   * that refused the transaction because it has just started: nothing was accepted there. Everything after it is a
   * read keyed by that hash, so a dropped socket during the wait costs one more lookup and
   * nothing else.
   */
  private async broadcast(messages: EncodeObject[]): Promise<IndexedTx> {
    let hash: string;
    try {
      const { broadcaster, signerAddress, fee, memo, startupRetry } = this.opts;
      const send = () => broadcaster.signAndBroadcastSync(signerAddress, messages, fee, memo);
      hash = broadcaster.resendsWhileStarting === true ? await send() : await sendUntilStarted(send, startupRetry);
    } catch (e) {
      // CheckTx refused it (BroadcastTxError) -> CHAIN_TX_REJECTED with code and log kept.
      throw classifyBroadcastError(e);
    }
    const tx = await this.awaitInclusion(hash);
    return requireExecuted(tx, hash);
  }

  /**
   * Settles a broadcast whose outcome was unknown (CHAIN_TX_INCLUSION_UNKNOWN, `details.txHash`)
   * without signing again: one lookup by hash. Undefined while the chain has not included the
   * transaction (it may still sit in a mempool, or never land); the first message response once
   * it has; the same CHAIN_TX_FAILED as broadcast when it landed and the state machine rejected
   * it. A failed lookup is CHAIN_QUERY_UNAVAILABLE (retriable).
   */
  private async resume(txHash: string, typeUrl: string): Promise<Uint8Array | undefined> {
    let tx: IndexedTx | null;
    try {
      tx = await this.opts.broadcaster.getTx(txHash);
    } catch (cause) {
      throw new TrueOpenError('CHAIN_REJECT', 'CHAIN_QUERY_UNAVAILABLE', `tx ${txHash} lookup failed`, { retriable: true, cause });
    }
    if (tx === null) return undefined;
    return firstResponse(requireExecuted(tx, txHash), typeUrl);
  }

  /** createSession's result for a transaction whose inclusion was unknown; see resume. */
  async resumeCreateSession(txHash: string): Promise<CreateSessionResult | undefined> {
    const bytes = await this.resume(txHash, TYPE_URL.createSession);
    if (bytes === undefined) return undefined;
    const r = decodeMsgCreateSessionResponse(bytes);
    return { sessionId: r.sessionId, owner: this.opts.signerAddress, nonce: r.sessionNonce, status: r.status };
  }

  /** createIsolatedSession's result for a transaction whose inclusion was unknown; see resume. */
  async resumeCreateIsolatedSession(txHash: string): Promise<CreateIsolatedSessionResult | undefined> {
    const bytes = await this.resume(txHash, TYPE_URL.createIsolatedSession);
    if (bytes === undefined) return undefined;
    const r = decodeMsgCreateIsolatedSessionResponse(bytes);
    // Account funding: the refund target is always ACCOUNT = the funder (msg_session.proto).
    const funder = { kind: 'ACCOUNT' as const, accountAddress: this.opts.signerAddress };
    return { sessionId: r.sessionId, owner: r.owner, nonce: r.sessionNonce, status: r.status, funder, refundTarget: funder };
  }

  private async awaitInclusion(hash: string): Promise<IndexedTx> {
    const policy = this.opts.inclusion ?? DEFAULT_TX_INCLUSION;
    const attempts = Math.max(1, policy.attempts);
    const sleep = policy.sleep ?? ((ms: number) => new Promise((r) => setTimeout(r, ms)));
    let lastLookupError: unknown;
    for (let attempt = 0; attempt < attempts; attempt += 1) {
      if (attempt > 0) await sleep(policy.intervalMs);
      try {
        const tx = await this.opts.broadcaster.getTx(hash);
        if (tx !== null) return tx;
        lastLookupError = undefined;
      } catch (cause) {
        // A failed lookup is not a failed transaction. Keep asking.
        lastLookupError = cause;
      }
    }
    // The transaction may still land. Say so rather than implying it did not, and name the
    // hash so the caller can settle the question instead of resubmitting blind.
    throw new TrueOpenError(
      'CHAIN_REJECT',
      'CHAIN_TX_INCLUSION_UNKNOWN',
      `tx ${hash} was broadcast but not observed on chain within ${attempts} lookups; it may still be included -- ` +
        'settle it by hash (resumeCreateSession / resumeCreateIsolatedSession, or query the tx) before resubmitting',
      {
        retriable: false,
        userAction: `query tx ${hash} on chain`,
        details: { txHash: hash },
        ...(lastLookupError !== undefined ? { cause: lastLookupError } : {}),
      },
    );
  }

  async createSession(input?: CreateSessionInput): Promise<CreateSessionResult> {
    encodeMsgCreateSession({ ...input, signer: this.opts.signerAddress });
    const res = await this.broadcast([
      { typeUrl: TYPE_URL.createSession, value: { ...input, signer: this.opts.signerAddress } },
    ]);
    const r = decodeMsgCreateSessionResponse(firstResponse(res, TYPE_URL.createSession));
    // The node response has no owner field; MsgCreateSession.signer_address is the session
    // owner, so use it to fill the field in.
    return { sessionId: r.sessionId, owner: this.opts.signerAddress, nonce: r.sessionNonce, status: r.status };
  }

  async createIsolatedSession(input: CreateIsolatedSessionInput): Promise<CreateIsolatedSessionResult> {
    if (input.funderAddress !== this.opts.signerAddress) {
      throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_ISOLATED_SESSION_INVALID',
        `the owner proof binds funder ${input.funderAddress}, but this writer signs as ${this.opts.signerAddress}`);
    }
    const msg: MsgCreateIsolatedSession = {
      funderAddress: this.opts.signerAddress,
      ownerPubkey: input.ownerPubkey,
      ownerProofSignature: input.ownerProofSignature,
      refundTarget: input.refundTarget,
      ...(input.sessionKey !== undefined ? { sessionKey: input.sessionKey } : {}),
      initialDeposit: input.initialDeposit,
      adminReserve: input.adminReserve,
      initialBuilder: input.initialBuilder,
    };
    encodeMsgCreateIsolatedSession(msg);
    const res = await this.broadcast([{ typeUrl: TYPE_URL.createIsolatedSession, value: msg }]);
    const r = decodeMsgCreateIsolatedSessionResponse(firstResponse(res, TYPE_URL.createIsolatedSession));
    return {
      sessionId: r.sessionId,
      owner: r.owner,
      nonce: r.sessionNonce,
      status: r.status,
      funder: { kind: 'ACCOUNT', accountAddress: this.opts.signerAddress },
      refundTarget: input.refundTarget,
    };
  }

  async depositSession(input: DepositSessionInput) {
    const typeUrl = SESSION_FUNDING_TYPE_URL.depositSession;
    const tx = await this.broadcast([{ typeUrl, value: { ...input, signer: this.opts.signerAddress } }]);
    return decodeDepositSession(firstResponse(tx, typeUrl));
  }

  async withdrawSession(input: WithdrawSessionInput) {
    const typeUrl = SESSION_FUNDING_TYPE_URL.withdrawSession;
    const tx = await this.broadcast([{ typeUrl, value: { ...input, signer: this.opts.signerAddress } }]);
    return decodeWithdrawSession(firstResponse(tx, typeUrl));
  }

  async cancelOrder(input: CancelOrderInput): Promise<CancelOrderResult> {
    // The frozen wire contract's MsgCancelOrder has no owner_signature, so input.ownerSignature
    // is never sent on-chain.
    const value = {
      signer: this.opts.signerAddress,
      sessionId: input.sessionId,
      orderSequence: input.orderSequence,
    };
    const res = await this.broadcast([{ typeUrl: TYPE_URL.cancelOrder, value }]);
    return decodeMsgCancelOrderResponse(firstResponse(res, TYPE_URL.cancelOrder));
  }

  async updateSessionKey(input: UpdateSessionKeyInput): Promise<MsgUpdateSessionKeyResponse> {
    const value = { signer: this.opts.signerAddress, sessionId: input.sessionId, action: input.action };
    const res = await this.broadcast([{ typeUrl: TYPE_URL.updateSessionKey, value }]);
    return decodeMsgUpdateSessionKeyResponse(firstResponse(res, TYPE_URL.updateSessionKey));
  }
}

/**
 * The included transaction, or the error of one the state machine rejected. Not retriable: the
 * same bytes will be rejected the same way, and the sequence has already advanced. A session-key
 * registration failure gets its own code (CHAIN_SESSION_KEY_INVALID, ...; see
 * sessionTxFailureCode), with details.txFailure 'CHAIN_TX_FAILED'.
 */
function requireExecuted(tx: IndexedTx, hash: string): IndexedTx {
  if (tx.code === 0) return tx;
  const session = sessionTxFailureCode(tx.code, tx.rawLog);
  throw new TrueOpenError(
    'CHAIN_REJECT',
    session ?? 'CHAIN_TX_FAILED',
    `tx ${hash} failed on chain with code ${tx.code}: ${tx.rawLog}`,
    {
      category: 'chain-rejected',
      details: { txHash: hash, code: tx.code, log: tx.rawLog, ...(session !== undefined ? { txFailure: 'CHAIN_TX_FAILED' } : {}) },
    },
  );
}

function firstResponse(res: IndexedTx, typeUrl: string): Uint8Array {
  const first = res.msgResponses[0];
  if (!first) {
    throw new TrueOpenError('CHAIN_REJECT', 'CHAIN_TX_NO_RESPONSE', `tx succeeded but returned no msgResponses for ${typeUrl}`);
  }
  return first.value;
}

/** Composes a read port with a write adapter into a full ChainClient. */
export function composeChainClient(reader: ChainReader, writer: CosmjsChainWriter): ChainClient {
  return {
    querySession: (id) => reader.querySession(id),
    querySessionNonce: (a) => reader.querySessionNonce(a),
    createSession: (i) => writer.createSession(i),
    createIsolatedSession: (i) => writer.createIsolatedSession(i),
    resumeCreateSession: (h) => writer.resumeCreateSession(h),
    resumeCreateIsolatedSession: (h) => writer.resumeCreateIsolatedSession(h),
    depositSession: (i) => writer.depositSession(i),
    withdrawSession: (i) => writer.withdrawSession(i),
    cancelOrder: (i) => writer.cancelOrder(i),
    updateSessionKey: (i) => writer.updateSessionKey(i),
  };
}
