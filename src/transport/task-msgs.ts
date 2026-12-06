import { canonicalAccountAddressBytes } from '../codec/address';
import { atomicAmount, validateInitialBuilder } from './session-funding';
import { ProtoWriter, ProtoReader } from '../codec/protobuf';
import { hash32Text, strictHash32 } from '../codec/hash32';
import { TrueOpenError } from '../errors/errors';
import type { SessionRefundTarget } from '../session/isolated-session';
import { nonzeroCanonicalFrHash32 } from '../shield/poseidon';

/**
 * Hand-written proto encoding + response decoding for the task.v1 user Msgs (no codegen
 * needed). The authoritative field numbers come from TrueOpen/wire's (third_party/wire
 * submodule) proto/task/v1/msg_session.proto: MsgCreateSession / MsgCancelOrder and their
 * responses have been checked field-by-field against the pinned wire release.
 *
 * The challenge Msg in wire is MsgOpenChallengeRound, which the SDK does not support yet.
 *
 * Hash32 representation convention: on the node side, session_id / task_id are `bytes`
 * in the proto (raw 32 bytes), while nexus's IngressAPI requires the Hash32 text form,
 * `0x` + 64 lowercase hex (ADR-0034). The SDK uses that text form as its single
 * representation, converting text <-> bytes only at the node proto boundary:
 * bytes -> text on decode, text -> bytes (strictly) on encode. That way the same string can
 * be sent to nexus as-is, with no re-encoding.
 */

/** hub.v1.MutationStatusV1 (enum, wire=varint). */
const MUTATION_STATUS_V1 = [
  'MUTATION_STATUS_V1_UNSPECIFIED',
  'MUTATION_STATUS_V1_APPLIED',
  'MUTATION_STATUS_V1_NOOP',
] as const;

function mutationStatus(value: bigint): string {
  return MUTATION_STATUS_V1[Number(value)] ?? `MUTATION_STATUS_V1_UNKNOWN_${value.toString()}`;
}

export const TYPE_URL = {
  createSession: '/task.v1.MsgCreateSession',
  createIsolatedSession: '/task.v1.MsgCreateIsolatedSession',
  cancelOrder: '/task.v1.MsgCancelOrder',
  updateSessionKey: '/task.v1.MsgUpdateSessionKey',
} as const;

/**
 * task.v1.SessionKeyGrantV1 (msg_session.proto):
 *   bytes session_key = 1; uint64 expiry_height = 2; shared.v1.Amount spend_cap = 3;
 * (Amount { string atomic_units = 1; }). A registered session key signs delegated orders and
 * SDK requests on the owner's behalf (ADR-0037).
 */
export interface SessionKeyGrant {
  /** The key's 20-byte address (not the public key). */
  readonly sessionKey: Uint8Array;
  /** Block height after which the key is no longer valid. */
  readonly expiryHeight: bigint;
  /** Canonical decimal in atomic units; "0" means unlimited. */
  readonly spendCap: string;
}

function invalidGrant(why: string): TrueOpenError {
  return new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SESSION_KEY_INVALID', `invalid session key grant: ${why}`);
}

/**
 * Checks what an encoder can know without the chain height: key length and non-zero, the cap
 * form, and a non-zero expiry. The owner-address and height-window checks belong to the client.
 */
export function validateGrant(g: SessionKeyGrant): void {
  if (g.sessionKey.length !== 20) throw invalidGrant(`session_key must be 20 bytes, got ${g.sessionKey.length}`);
  if (g.sessionKey.every((b) => b === 0)) throw invalidGrant('session_key must not be all zero');
  if (!/^(0|[1-9][0-9]*)$/.test(g.spendCap)) {
    throw invalidGrant(`spend_cap must be a canonical decimal (0 or [1-9][0-9]*), got ${JSON.stringify(g.spendCap)}`);
  }
  // The chain parses the cap as a u64 (node ParseAmount) and heights live in [0, 2^63 - 1]
  // (node IsBlockHeightV1); anything larger is ERR_SESSION_KEY_INVALID on chain, after the fee.
  if (BigInt(g.spendCap) > U64_MAX) throw invalidGrant(`spend_cap must fit a u64 (at most ${U64_MAX}), got ${g.spendCap}`);
  if (g.expiryHeight <= 0n) throw invalidGrant('expiry_height must be non-zero');
  if (g.expiryHeight > MAX_BLOCK_HEIGHT) throw invalidGrant(`expiry_height must be at most ${MAX_BLOCK_HEIGHT}, got ${g.expiryHeight}`);
}

const U64_MAX = (1n << 64n) - 1n;
const MAX_BLOCK_HEIGHT = (1n << 63n) - 1n;

/** Amount { atomic_units = 1 }; written even for "0" so an unlimited cap is explicit. */
function encodeAmount(atomicUnits: string): Uint8Array {
  return new ProtoWriter().string(1, atomicUnits).finish();
}

function encodeGrant(g: SessionKeyGrant): Uint8Array {
  validateGrant(g);
  return new ProtoWriter()
    .bytes(1, g.sessionKey)
    .uint64(2, g.expiryHeight)
    .message(3, encodeAmount(g.spendCap))
    .finish();
}

// ---- MsgCreateSession (signer_address=1, session_key=2, initial_deposit=3, initial_builder=4) ----
/**
 * Phase 1 (wire #49): a Session is prefunded and bound to its first dispatching Builder when it is
 * created. initial_deposit is a shared.v1.Amount (always written, like every Amount here);
 * initial_builder is the Builder's canonical account address.
 */
export interface MsgCreateSession {
  readonly signer: string;
  /** Optional session key registered together with the session. */
  readonly sessionKey?: SessionKeyGrant;
  /** Required: the Builder the Session is bound to from creation (no unbound state). */
  readonly initialBuilder?: string;
  /** Canonical decimal atomic units of the business denom; at least the frozen session_min_prefund. */
  readonly initialDeposit?: string;
}
export function encodeMsgCreateSession(m: MsgCreateSession): Uint8Array {
  if (m.initialBuilder === undefined || m.initialBuilder === '') {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SESSION_INITIAL_BUILDER_REQUIRED', 'Phase 1 MsgCreateSession requires initial_builder');
  }
  validateInitialBuilder(m.initialBuilder);
  const w = new ProtoWriter().string(1, m.signer);
  if (m.sessionKey !== undefined) w.message(2, encodeGrant(m.sessionKey));
  w.message(3, encodeAmount(atomicAmount(m.initialDeposit ?? '0').atomicUnits));
  w.string(4, m.initialBuilder);
  return w.finish();
}
/**
 * MsgCreateSessionResponse (node msg_session.proto):
 *   bytes session_id = 1; uint64 session_nonce = 2; MutationStatusV1 status = 3;
 * node does not return owner / next_session_nonce -- the caller fills in owner from the
 * tx signer (signer_address is the session owner); this layer never fabricates it.
 */
export interface MsgCreateSessionResponse {
  /** Hash32 text, `0x` + 64 lowercase hex (32-byte bytes field on the node side). */
  readonly sessionId: string;
  readonly sessionNonce: bigint;
  readonly status: string;
}
export function decodeMsgCreateSessionResponse(bytes: Uint8Array): MsgCreateSessionResponse {
  const r = new ProtoReader(bytes);
  let sessionId = '';
  let sessionNonce = 0n;
  let status = mutationStatus(0n);
  while (!r.eof) {
    const { field, wire } = r.tag();
    switch (field) {
      case 1: sessionId = hash32Text(r.bytes()); break;
      case 2: sessionNonce = r.uint64(); break;
      case 3: status = mutationStatus(r.uint64()); break;
      default: r.skip(wire);
    }
  }
  return { sessionId, sessionNonce, status };
}

// ---- MsgCreateIsolatedSession (funder_address=1, owner_pubkey=2, owner_proof_signature=3,
//      refund_target=4, session_key=5, initial_deposit=6, admin_reserve=7, initial_builder=8) ----
export interface MsgCreateIsolatedSession {
  /** Canonical Bech32 account address paying initial_deposit + admin_reserve. */
  readonly funderAddress: string;
  /** 33-byte compressed secp256k1 public key of the fresh one-time session owner. */
  readonly ownerPubkey: Uint8Array;
  /** 64-byte strict low-S secp256k1 signature over TRUEOPEN_ISOLATED_SESSION_OWNER_PROOF_V1. */
  readonly ownerProofSignature: Uint8Array;
  /** Fixed refund destination for withdrawals and close payouts. */
  readonly refundTarget: SessionRefundTarget;
  /** Optional session key grant registered atomically at session creation. */
  readonly sessionKey?: SessionKeyGrant;
  /** Canonical unsigned decimal atomic units fitting in uint64. */
  readonly initialDeposit: string;
  /** Canonical unsigned decimal atomic units fitting in uint64. */
  readonly adminReserve: string;
  /** Canonical Bech32 operator address of the initial dispatching Builder. */
  readonly initialBuilder: string;
}

function invalidIsolatedMsg(why: string): TrueOpenError {
  return new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_ISOLATED_SESSION_INVALID', `MsgCreateIsolatedSession: ${why}`);
}

function encodeRefundTarget(target: SessionRefundTarget): Uint8Array {
  if (target.kind === 'ACCOUNT') {
    canonicalAccountAddressBytes('refund_target.account_address', target.accountAddress);
    return new ProtoWriter().uint64(1, 1n).string(2, target.accountAddress).finish();
  }
  if (target.kind === 'SHIELD_NOTE') {
    const commitment = nonzeroCanonicalFrHash32('refund_target.note_commitment', target.noteCommitment);
    return new ProtoWriter().uint64(1, 2n).bytes(3, commitment).finish();
  }
  throw invalidIsolatedMsg(`unsupported refund_target kind ${JSON.stringify((target as { kind?: unknown }).kind)}`);
}

function checkU64Amount(field: string, value: string): string {
  const canonical = atomicAmount(value).atomicUnits;
  if (BigInt(canonical) > U64_MAX) {
    throw invalidIsolatedMsg(`${field} exceeds uint64 max (${U64_MAX}), got ${value}`);
  }
  return canonical;
}

export function encodeMsgCreateIsolatedSession(m: MsgCreateIsolatedSession): Uint8Array {
  canonicalAccountAddressBytes('funder_address', m.funderAddress);
  if (!(m.ownerPubkey instanceof Uint8Array) || m.ownerPubkey.length !== 33) {
    throw invalidIsolatedMsg(`owner_pubkey must be 33 bytes, got ${m.ownerPubkey instanceof Uint8Array ? m.ownerPubkey.length : typeof m.ownerPubkey}`);
  }
  if (m.ownerPubkey[0] !== 0x02 && m.ownerPubkey[0] !== 0x03) {
    throw invalidIsolatedMsg('owner_pubkey must be a compressed secp256k1 point (0x02 or 0x03)');
  }
  if (!(m.ownerProofSignature instanceof Uint8Array) || m.ownerProofSignature.length !== 64) {
    throw invalidIsolatedMsg(`owner_proof_signature must be 64 bytes, got ${m.ownerProofSignature instanceof Uint8Array ? m.ownerProofSignature.length : typeof m.ownerProofSignature}`);
  }
  if (m.initialBuilder === '') {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SESSION_INITIAL_BUILDER_REQUIRED', 'MsgCreateIsolatedSession requires initial_builder');
  }
  validateInitialBuilder(m.initialBuilder);
  const initialDeposit = checkU64Amount('initial_deposit', m.initialDeposit);
  const adminReserve = checkU64Amount('admin_reserve', m.adminReserve);

  const w = new ProtoWriter()
    .string(1, m.funderAddress)
    .bytes(2, m.ownerPubkey)
    .bytes(3, m.ownerProofSignature)
    .message(4, encodeRefundTarget(m.refundTarget));
  if (m.sessionKey !== undefined) w.message(5, encodeGrant(m.sessionKey));
  w.message(6, encodeAmount(initialDeposit));
  w.message(7, encodeAmount(adminReserve));
  w.string(8, m.initialBuilder);
  return w.finish();
}

/**
 * MsgCreateIsolatedSessionResponse (msg_session.proto):
 *   bytes session_id = 1; string owner_address = 2;
 *   uint64 session_nonce = 3; shared.v1.MutationStatusV1 status = 4;
 */
export interface MsgCreateIsolatedSessionResponse {
  /** Hash32 text, `0x` + 64 lowercase hex. */
  readonly sessionId: string;
  /** Canonical Bech32 address of the fresh one-time session owner. */
  readonly owner: string;
  readonly sessionNonce: bigint;
  readonly status: string;
}

export function decodeMsgCreateIsolatedSessionResponse(bytes: Uint8Array): MsgCreateIsolatedSessionResponse {
  const r = new ProtoReader(bytes);
  let sessionId = '';
  let owner = '';
  let sessionNonce = 0n;
  let status = mutationStatus(0n);
  while (!r.eof) {
    const { field, wire } = r.tag();
    switch (field) {
      case 1: sessionId = hash32Text(r.bytes()); break;
      case 2: owner = r.string(); break;
      case 3: sessionNonce = r.uint64(); break;
      case 4: status = mutationStatus(r.uint64()); break;
      default: r.skip(wire);
    }
  }
  return { sessionId, owner, sessionNonce, status };
}

/**
 * MsgCancelOrder (node msg_session.proto):
 *   bytes session_id = 1; uint64 order_sequence = 2; string signer_address = 3;
 * The frozen contract has **no** owner_signature: authorization is carried entirely by
 * the Cosmos account signature (signer=owner), with no second detached signature layer.
 * So CancelOrderInput.ownerSignature is never sent (see the comment in chain-client.ts),
 * and this encoder never writes that field.
 */
export interface MsgCancelOrder {
  readonly signer: string;
  /** Hash32 text, `0x` + 64 lowercase hex; decoded to 32 bytes before writing to the wire. */
  readonly sessionId: string;
  readonly orderSequence: bigint;
}
export function encodeMsgCancelOrder(m: MsgCancelOrder): Uint8Array {
  return new ProtoWriter()
    .bytes(1, strictHash32('session_id', m.sessionId))
    .uint64(2, m.orderSequence)
    .string(3, m.signer)
    .finish();
}

/**
 * MsgCancelOrderResponse (node msg_session.proto):
 *   bytes task_id = 1; uint64 cancelled_sequence = 2;
 *   uint64 next_expected_sequence = 3; MutationStatusV1 status = 4;
 * Note that field 1 is task_id (not session_id).
 */
export interface MsgCancelOrderResponse {
  /** Hash32 text, `0x` + 64 lowercase hex (32-byte bytes field on the node side). */
  readonly taskId: string;
  readonly cancelledSequence: bigint;
  readonly nextExpectedSequence: bigint;
  readonly cancelEffectiveHeight?: bigint;
  readonly status: string;
}
export function decodeMsgCancelOrderResponse(bytes: Uint8Array): MsgCancelOrderResponse {
  const r = new ProtoReader(bytes);
  let taskId = '';
  let cancelledSequence = 0n;
  let nextExpectedSequence = 0n;
  let cancelEffectiveHeight: bigint | undefined;
  let status = mutationStatus(0n);
  while (!r.eof) {
    const { field, wire } = r.tag();
    switch (field) {
      case 1: { const b = r.bytes(); taskId = b.length === 0 ? '' : hash32Text(b); break; }
      case 2: cancelledSequence = r.uint64(); break;
      case 3: nextExpectedSequence = r.uint64(); break;
      case 4: status = mutationStatus(r.uint64()); break;
      case 5: cancelEffectiveHeight = r.uint64(); break;
      default: r.skip(wire);
    }
  }
  return { taskId, cancelledSequence, nextExpectedSequence, status, ...(cancelEffectiveHeight !== undefined ? { cancelEffectiveHeight } : {}) };
}

/**
 * MsgUpdateSessionKey (node msg_session.proto):
 *   string signer_address = 1; bytes session_id = 2;
 *   oneof action { SessionKeyGrantV1 set = 3; ClearSessionKeyV1 clear = 4; }
 * ClearSessionKeyV1 is an empty message, so CLEAR is a length-0 field 4.
 */
export interface MsgUpdateSessionKey {
  readonly signer: string;
  /** Hash32 text, `0x` + 64 lowercase hex; decoded to 32 bytes before writing to the wire. */
  readonly sessionId: string;
  readonly action: { readonly set: SessionKeyGrant } | { readonly clear: true };
}
export function encodeMsgUpdateSessionKey(m: MsgUpdateSessionKey): Uint8Array {
  const action = sessionKeyAction(m.action);
  const w = new ProtoWriter().string(1, m.signer).bytes(2, strictHash32('session_id', m.sessionId));
  if (action.set !== undefined) w.message(3, encodeGrant(action.set));
  else w.message(4, new Uint8Array(0));
  return w.finish();
}

/**
 * Checks a MsgUpdateSessionKey action at runtime, as the node's UnmarshalAmino does for the
 * signed JSON: exactly one of `set` (a grant object) and `clear` (the boolean true). A missing
 * action, both, a null arm, `clear: false` and `clear: {}` are refused (wire
 * session_key_amino_v1.json negative_cases), so no encoder can commit an ambiguous action.
 */
export function sessionKeyAction(action: unknown): { readonly set?: SessionKeyGrant; readonly clear?: true } {
  if (typeof action !== 'object' || action === null || Array.isArray(action)) {
    throw invalidAction('the action must be an object');
  }
  const keys = Object.keys(action);
  const a = action as Record<string, unknown>;
  if (keys.length !== 1 || (keys[0] !== 'set' && keys[0] !== 'clear')) {
    throw invalidAction(`exactly one of set or clear is required, got ${JSON.stringify(keys)}`);
  }
  if (keys[0] === 'clear') {
    if (a.clear !== true) throw invalidAction(`clear must be the boolean true, got ${JSON.stringify(a.clear)}`);
    return { clear: true };
  }
  const set = a.set;
  if (typeof set !== 'object' || set === null || Array.isArray(set) || !((set as SessionKeyGrant).sessionKey instanceof Uint8Array)) {
    throw invalidAction('set must be a session key grant');
  }
  return { set: set as SessionKeyGrant };
}

function invalidAction(why: string): TrueOpenError {
  return new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SESSION_KEY_INVALID', `invalid session key update: ${why}`);
}

/**
 * MsgUpdateSessionKeyResponse (node msg_session.proto):
 *   optional bytes session_key_or_empty = 1; uint64 expiry_height = 2; Amount spend_cap = 3;
 *   Amount spent = 4; uint64 set_height = 5; MutationStatusV1 status = 6;
 *   optional uint64 effective_height = 7; optional PendingSessionKeyChangeV1 pending_change = 8;
 * The committed state. An absent key means the session has no key; a present key that is empty
 * or not 20 bytes is a malformed response.
 *
 * Phase 1 (wire #49): a restrictive change -- a different key, CLEAR, or a lower cap or earlier
 * expiry -- only registers: the fields above keep the current authorization, `pendingChange`
 * describes what takes effect, and `effectiveHeight` says when. Only a nonrestrictive same-key
 * renewal applies at once. Switch the signing key at `effectiveHeight`, not before.
 */
export interface MsgUpdateSessionKeyResponse {
  readonly sessionKey?: Uint8Array;
  readonly expiryHeight: bigint;
  readonly spendCap: string;
  readonly spent: string;
  readonly setHeight: bigint;
  readonly status: string;
  /** The height the change takes (or took) effect. */
  readonly effectiveHeight?: bigint;
  /** A registered change that is not yet effective. */
  readonly pendingChange?: PendingSessionKeyChange;
}

/** task.v1.PendingSessionKeyChangeV1: kind = 1 (SET = 1, CLEAR = 2); optional grant = 2; effective_height = 3. */
export interface PendingSessionKeyChange {
  readonly kind: 'SET' | 'CLEAR';
  readonly grant?: SessionKeyGrant;
  readonly effectiveHeight: bigint;
}

function decodeGrant(bytes: Uint8Array): SessionKeyGrant {
  const r = new ProtoReader(bytes);
  let sessionKey: Uint8Array = new Uint8Array(0);
  let expiryHeight = 0n;
  let spendCap = '0';
  while (!r.eof) {
    const { field, wire } = r.tag();
    switch (field) {
      case 1: sessionKey = r.bytes(); break;
      case 2: expiryHeight = r.uint64(); break;
      case 3: spendCap = decodeAmount(r.bytes()); break;
      default: r.skip(wire);
    }
  }
  return { sessionKey, expiryHeight, spendCap };
}

function decodePendingChange(bytes: Uint8Array): PendingSessionKeyChange {
  const r = new ProtoReader(bytes);
  let kind = 0n;
  let grant: SessionKeyGrant | undefined;
  let effectiveHeight = 0n;
  while (!r.eof) {
    const { field, wire } = r.tag();
    switch (field) {
      case 1: kind = r.uint64(); break;
      case 2: grant = decodeGrant(r.bytes()); break;
      case 3: effectiveHeight = r.uint64(); break;
      default: r.skip(wire);
    }
  }
  if (kind !== 1n && kind !== 2n) {
    throw new TrueOpenError('CHAIN_REJECT', 'CHAIN_QUERY_MALFORMED', `chain response returned an unknown pending session key change kind ${kind}`);
  }
  return { kind: kind === 1n ? 'SET' : 'CLEAR', ...(grant !== undefined ? { grant } : {}), effectiveHeight };
}

function decodeAmount(bytes: Uint8Array): string {
  const r = new ProtoReader(bytes);
  let atomicUnits = '';
  while (!r.eof) {
    const { field, wire } = r.tag();
    if (field === 1) atomicUnits = r.string();
    else r.skip(wire);
  }
  // An unset atomic_units is the proto3 default, i.e. zero.
  return atomicUnits === '' ? '0' : atomicUnits;
}

export function decodeMsgUpdateSessionKeyResponse(bytes: Uint8Array): MsgUpdateSessionKeyResponse {
  const r = new ProtoReader(bytes);
  let sessionKey: Uint8Array | undefined;
  let expiryHeight = 0n;
  let spendCap = '0';
  let spent = '0';
  let setHeight = 0n;
  let status = mutationStatus(0n);
  let effectiveHeight: bigint | undefined;
  let pendingChange: PendingSessionKeyChange | undefined;
  while (!r.eof) {
    const { field, wire } = r.tag();
    switch (field) {
      case 1: {
        // Field 1 is `optional`, so presence is observable: absent = no key, but a key that
        // is present must be exactly 20 bytes (an empty one is malformed, not "no key").
        const k = r.bytes();
        if (k.length !== 20) {
          throw new TrueOpenError(
            'CHAIN_REJECT',
            'CHAIN_QUERY_MALFORMED',
            `chain response returned malformed session_key_or_empty (${k.length} bytes, want 20)`,
          );
        }
        sessionKey = k;
        break;
      }
      case 2: expiryHeight = r.uint64(); break;
      case 3: spendCap = decodeAmount(r.bytes()); break;
      case 4: spent = decodeAmount(r.bytes()); break;
      case 5: setHeight = r.uint64(); break;
      case 6: status = mutationStatus(r.uint64()); break;
      case 7: effectiveHeight = r.uint64(); break;
      case 8: pendingChange = decodePendingChange(r.bytes()); break;
      default: r.skip(wire);
    }
  }
  return {
    ...(sessionKey !== undefined ? { sessionKey } : {}),
    expiryHeight, spendCap, spent, setHeight, status,
    ...(effectiveHeight !== undefined ? { effectiveHeight } : {}),
    ...(pendingChange !== undefined ? { pendingChange } : {}),
  };
}
