import type { CreateSessionInput, DepositSessionInput, WithdrawSessionInput, DepositSessionResult, WithdrawSessionResult } from './session-funding';
import type { StreamStateView } from '../types/node';
import type { SessionKeyGrant, MsgUpdateSessionKeyResponse } from './task-msgs';
import type { SessionFunder, SessionRefundTarget } from '../session/isolated-session';

/**
 * Read port: node task.v1 Query (the authoritative snapshot).
 * Can be implemented via a REST gateway (fetch, no codegen needed) or gRPC.
 */
export interface ChainReader {
  querySession(sessionId: string): Promise<StreamStateView>;
  querySessionNonce(address: string): Promise<{ nextSessionNonce: bigint }>;
}

/**
 * Full port: read plus user tx (broadcast via Cosmos Tx, needs CosmJS + proto codegen).
 * Adapters implement this separately; business logic and mocks depend on this interface only.
 */
export interface ChainClient extends ChainReader {
  /**
   * Phase 1: the Session is prefunded and bound to its first Builder in the same tx; with
   * `sessionKey`, the key is registered there too.
   */
  createSession(input?: CreateSessionInput): Promise<CreateSessionResult>;
  /** Creates an isolated session whose funding and refund target are separated from the fresh one-time owner. */
  createIsolatedSession?(input: CreateIsolatedSessionInput): Promise<CreateIsolatedSessionResult>;
  /**
   * Settles a createSession whose outcome was unknown (CHAIN_TX_INCLUSION_UNKNOWN, `details.txHash`)
   * by one lookup of that hash, never by signing again: undefined while the chain has not included
   * the transaction, the result once it has, CHAIN_TX_FAILED when it landed and was rejected.
   */
  resumeCreateSession?(txHash: string): Promise<CreateSessionResult | undefined>;
  /** The same for createIsolatedSession. */
  resumeCreateIsolatedSession?(txHash: string): Promise<CreateIsolatedSessionResult | undefined>;
  /** Adds funds to the Session (owner wallet only). */
  depositSession?(input: DepositSessionInput): Promise<DepositSessionResult>;
  /** Registers a delayed withdrawal or CLOSE (owner wallet only). */
  withdrawSession?(input: WithdrawSessionInput): Promise<WithdrawSessionResult>;
  /** Registers, replaces or clears the session's registered key (restrictive changes are delayed). */
  updateSessionKey(input: UpdateSessionKeyInput): Promise<MsgUpdateSessionKeyResponse>;
  cancelOrder(input: CancelOrderInput): Promise<CancelOrderResult>;
}

export interface UpdateSessionKeyInput {
  /** Hash32 text, `0x` + 64 lowercase hex. */
  readonly sessionId: string;
  readonly action: { readonly set: SessionKeyGrant } | { readonly clear: true };
}

export interface CreateSessionResult {
  /** Hash32 text, `0x` + 64 lowercase hex (32-byte bytes field in the node proto); can be sent to nexus as-is. */
  readonly sessionId: string;
  /** Session owner; not present on the node response, filled in by the write side from the tx signer. */
  readonly owner: string;
  /** node MsgCreateSessionResponse.session_nonce (the nonce this session uses). */
  readonly nonce: bigint;
  /** Enum name from hub.v1.MutationStatusV1 (APPLIED / NOOP / ...). */
  readonly status: string;
}

export interface CreateIsolatedSessionInput {
  /**
   * The funder account the owner proof was signed for; the adapter must sign and pay with it
   * (it refuses another signer, since the chain would reject the proof after the fee).
   */
  readonly funderAddress: string;
  /** 33-byte compressed secp256k1 public key of the one-time owner. */
  readonly ownerPubkey: Uint8Array;
  /** 64-byte strict low-S secp256k1 signature over TRUEOPEN_ISOLATED_SESSION_OWNER_PROOF_V1. */
  readonly ownerProofSignature: Uint8Array;
  readonly refundTarget: SessionRefundTarget;
  readonly sessionKey?: SessionKeyGrant;
  readonly initialDeposit: string;
  readonly adminReserve: string;
  readonly initialBuilder: string;
}

export interface CreateIsolatedSessionResult extends CreateSessionResult {
  readonly funder: SessionFunder;
  readonly refundTarget: SessionRefundTarget;
}

export interface CancelOrderInput {
  /** Hash32 text, `0x` + 64 lowercase hex. */
  readonly sessionId: string;
  readonly orderSequence: bigint;
  /**
   * @deprecated The frozen wire contract's MsgCancelOrder no longer has an owner_signature
   * field (authorization is handled by the Cosmos account signature instead). Any value passed
   * here is no longer sent on-chain; the field is kept only so callers don't break.
   */
  readonly ownerSignature?: string;
}
export interface CancelOrderResult {
  /** Hash32 text, `0x` + 64 lowercase hex; the node returns task_id here, not session_id. */
  readonly taskId: string;
  readonly cancelledSequence: bigint;
  readonly cancelEffectiveHeight?: bigint;
  readonly nextExpectedSequence: bigint;
  /** Enum name from hub.v1.MutationStatusV1. */
  readonly status: string;
}
