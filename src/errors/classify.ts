import { OpenTaskResponseSchema } from '../gen/nexus/v1/ingress_pb.js';
import { ConnectError, Code } from '@connectrpc/connect';
import { TrueOpenError } from './errors';
import type { ErrorCategory, ErrorFamily } from './errors';

interface Rule {
  readonly category: ErrorCategory;
  readonly retriable: boolean;
  readonly switchSource: boolean;
}

const rule = (category: ErrorCategory, retriable: boolean, switchSource: boolean): Rule => ({ category, retriable, switchSource });

/**
 * nexus puts a stable code at the start of its error messages ("NEXUS_DATA_EXPIRED: ...").
 * That code is more precise than the Connect code, so it wins when present.
 */
const BY_NEXUS_CODE: Readonly<Record<string, Rule>> = {
  NEXUS_INGRESS_ATTEMPT_STALE: rule('conflict', true, false),
  NEXUS_INGRESS_BUILDER_SET_STALE: rule('expired', true, false),
  NEXUS_INGRESS_ORDER_FUTURE: rule('expired', true, false),
  NEXUS_INGRESS_SESSION_BALANCE_INSUFFICIENT: rule('invalid', false, false),
  NEXUS_INGRESS_SESSION_CLOSING: rule('conflict', false, false),
  NEXUS_INGRESS_INFLIGHT_LIMIT: rule('capacity', true, false),
  NEXUS_INGRESS_ORDER_LOCKED: rule('conflict', false, false),
  NEXUS_INGRESS_NO_CAPACITY: rule('capacity', true, true),
  // A Builder with a pending service-key rotation takes no new work until its activation height
  // (service_key_rotation_effective_height); route new work elsewhere, as for NO_CAPACITY.
  NEXUS_INGRESS_BUILDER_KEY_ROTATING: rule('capacity', true, true),
  NEXUS_OUTPUT_REPLICA_NOT_READY: rule('data-unavailable', true, true),
  NEXUS_INGRESS_ORDER_STALE: rule('expired', true, false),
  NEXUS_INGRESS_DISPATCH_NOT_READY: rule('data-unavailable', true, false),
  NEXUS_INGRESS_SESSION_BOUND_ELSEWHERE: rule('conflict', true, false),
  NEXUS_INGRESS_TAKEOVER_PENDING: rule('data-unavailable', true, false),
  SDK_AUTH_INVALID_SIGNATURE: rule('auth', false, false),
  SDK_AUTH_EXPIRED: rule('expired', true, false),
  // A replayed nonce: a new request with a fresh nonce is fine.
  SDK_AUTH_REPLAY: rule('auth', true, false),
  // Session grants. An expired grant is fixed by a new grant (IngressClient renews it and sends
  // the request once more); an invalid grant or a method outside the session-allowed set is not.
  SDK_AUTH_SESSION_GRANT_INVALID: rule('auth', false, false),
  SDK_AUTH_SESSION_GRANT_EXPIRED: rule('expired', true, false),
  SDK_AUTH_SESSION_METHOD_NOT_ALLOWED: rule('auth', false, false),
  // A registered session key's order would take spent + max_fee past its nonzero spend_cap
  // (ADR-0037): the owner raises the cap with MsgUpdateSessionKey, or the wallet signs instead.
  // A registered key reported expired arrives as SDK_AUTH_SESSION_GRANT_EXPIRED; IngressClient
  // only renews and resends a request that carried a grant, and marks the answer to a request
  // without one not retriable (except inside the key-change window, see
  // RegisteredSessionKeys.retryAfterKeyChange). A key-signed Task Data request answered
  // DATA_ACCESS_INVALID_SIGNATURE is marked switchSource (a Builder without the Task says that).
  SDK_AUTH_SESSION_KEY_SPEND_CAP_EXCEEDED: rule('auth', false, false),
  // The same failures on the Task data path (TaskDataRequestAuthV1).
  DATA_ACCESS_INVALID_SIGNATURE: rule('auth', false, false),
  DATA_ACCESS_DENIED: rule('auth', false, false),
  DATA_ACCESS_SESSION_GRANT_INVALID: rule('auth', false, false),
  DATA_ACCESS_SESSION_GRANT_EXPIRED: rule('expired', true, false),
  DATA_ACCESS_SESSION_METHOD_NOT_ALLOWED: rule('auth', false, false),
  // ConfirmOpenTask is not callable in V1, and the retired RPCs (SubmitOrder, FetchOutputRef,
  // RefreshCredential) always refuse: no retry, anywhere, helps.
  NEXUS_INGRESS_CONTRACT_NOT_FROZEN: rule('invalid', false, false),
  NEXUS_INGRESS_METHOD_RETIRED: rule('invalid', false, false),
  NEXUS_DATA_UNAUTHORIZED: rule('auth', false, false),
  NEXUS_OUTPUT_UNAUTHORIZED: rule('auth', false, false),
  // The Task data request's own expiry height passed: re-sign and retry on the same Builder.
  NEXUS_DATA_EXPIRED: rule('expired', true, false),
  // The object's retention passed on this Builder: another Builder may still hold it.
  DATA_EXPIRED: rule('data-unavailable', false, true),
  NEXUS_DATA_NOT_FOUND: rule('not-found', false, true),
  // This Builder was not selected for the task; the selected ones have it.
  NEXUS_INGRESS_NOT_SELECTED_BUILDER: rule('not-found', false, true),
  NEXUS_DATA_NOT_READY: rule('data-unavailable', true, false),
  NEXUS_DATA_SERVICE_KEY_UNAVAILABLE: rule('data-unavailable', true, true),
  NEXUS_DATA_AUTHORITY_UNAVAILABLE: rule('data-unavailable', true, true),
  NEXUS_INGRESS_STAGE1_UNAVAILABLE: rule('data-unavailable', true, true),
  NEXUS_INGRESS_SERVICE_KEY_AUTHORITY_UNAVAILABLE: rule('data-unavailable', true, true),
  NEXUS_DATA_STREAM_INTERRUPTED: rule('transport', true, true),
  NEXUS_OUTPUT_STREAM_STOPPED: rule('data-unavailable', true, true),
  NEXUS_OUTPUT_STREAM_DISABLED: rule('data-unavailable', false, true),
  NEXUS_OUTPUT_EXPIRED: rule('expired', false, true),
  NEXUS_DATA_CAPACITY: rule('capacity', true, true),
  NEXUS_OUTPUT_SUBSCRIBER_OVERFLOW: rule('capacity', true, false),
  NEXUS_DATA_MALFORMED: rule('invalid', false, false),
  NEXUS_INGRESS_MALFORMED: rule('invalid', false, false),
  NEXUS_DATA_RANGE_INVALID: rule('invalid', false, false),
  NEXUS_INGRESS_ORDER_HAS_NO_TASK_HASH: rule('invalid', false, false),
  // The Builder already holds another version of this task (pending or finished) and keeps it;
  // replacing an order is not supported yet. Sending the refused version to a Builder that has not
  // seen the first one would leave the Builders holding different versions, so do not switch source.
  NEXUS_INGRESS_ORDER_REPLACEMENT_UNSUPPORTED: rule('conflict', false, false),
  NEXUS_INGRESS_TASK_TERMINAL: rule('conflict', false, false),
  // The signed order is past its order_expire_height: the chain no longer admits it, so neither a
  // new request nor another Builder helps. A new order (a new sequence) is needed.
  NEXUS_INGRESS_ORDER_EXPIRED: rule('expired', false, false),
  NEXUS_DATA_CONFLICT: rule('conflict', false, false),
  NEXUS_DATA_HASH_MISMATCH: rule('data-corrupt', false, true),
  NEXUS_DATA_STORAGE: rule('internal', false, true),
};

/** Fallback by Connect code when the message carries no nexus code (or an unknown one). */
function byConnectCode(code: Code): Rule {
  switch (code) {
    case Code.Unavailable:
    case Code.Aborted:
      return rule('transport', true, true);
    case Code.DeadlineExceeded:
      // nexus maps an expired request window to DeadlineExceeded too; either way a new
      // request is the fix.
      return rule('expired', true, false);
    case Code.ResourceExhausted:
      return rule('capacity', true, true);
    case Code.Unauthenticated:
    case Code.PermissionDenied:
      return rule('auth', false, false);
    case Code.NotFound:
      return rule('not-found', false, true);
    case Code.AlreadyExists:
      return rule('conflict', false, false);
    case Code.InvalidArgument:
    case Code.OutOfRange:
    case Code.FailedPrecondition:
    case Code.Unimplemented:
      return rule('invalid', false, false);
    case Code.DataLoss:
      return rule('data-corrupt', false, true);
    case Code.Canceled:
      return rule('transport', false, false);
    default:
      // Internal / Unknown: the peer failed without saying why.
      return rule('internal', false, true);
  }
}

/**
 * A failure that never reached a server answer. Connect wraps the local error as
 * Unknown/Internal with the original as `cause` (for example a TLS failure), except that
 * connect-node reports a socket error (refused connection, reset, unreachable host) as
 * Unavailable, again with the socket error as `cause`. An error decoded from the server's
 * response has no cause, so a server-sent Unavailable is not mistaken for a local one.
 */
function isClientSideFailure(err: ConnectError): boolean {
  if (err.cause === undefined) return false;
  if (err.code === Code.Unknown || err.code === Code.Internal) return true;
  return err.code === Code.Unavailable && isSocketError(err.cause);
}

/** A Node.js system error from the socket layer: it carries a `syscall` or an `E...` errno code. */
function isSocketError(cause: unknown): boolean {
  if (cause === null || typeof cause !== 'object') return false;
  const c = cause as { syscall?: unknown; code?: unknown };
  return typeof c.syscall === 'string' || (typeof c.code === 'string' && /^E[A-Z]+$/.test(c.code));
}

/**
 * Transport failure. Retriable, unless the SDK refused the connection on purpose (a
 * TrueOpenError in the cause chain, for example a certificate that does not match the
 * on-chain fingerprint): that fails the same way until the peer changes.
 */
function clientSideRule(err: ConnectError): Rule {
  let current: unknown = err.cause;
  for (let depth = 0; depth < 8 && current !== undefined && current !== null; depth += 1) {
    if (current instanceof TrueOpenError) return rule('transport', false, true);
    current = (current as { cause?: unknown }).cause;
  }
  return rule('transport', true, true);
}

/** The leading `NEXUS_*` / `SDK_*` / `DATA_*` code of a nexus error message, if any. */
export function nexusErrorCode(message: string): string | undefined {
  const m = /^(?:\[[a-z_]+\]\s*)?((?:NEXUS|SDK|DATA)_[A-Z0-9_]+)(?::|$|\s)/.exec(message);
  return m?.[1];
}

/**
 * Turns an error from a nexus call into a typed TrueOpenError.
 *
 * `code` is the nexus code from the message when there is one (for example
 * `NEXUS_DATA_EXPIRED`), `NEXUS_TRANSPORT_FAILED` for a local failure that got no answer, and
 * `NEXUS_CONNECT_<CONNECT_CODE>` otherwise. `category`, `retriable` and
 * `switchSource` say what to do about it. The original error stays as `cause`, so a
 * certificate mismatch underneath is still found by walking the cause chain. A TrueOpenError
 * is returned unchanged, and anything that is not a Connect error is left alone.
 */
export function classifyNexusError(err: unknown): unknown {
  if (err instanceof TrueOpenError) return err;
  if (!(err instanceof ConnectError)) return err;
  // A local failure's message is not a nexus answer, so no code is read from it.
  const local = isClientSideFailure(err);
  const nexusCode = local ? undefined : nexusErrorCode(err.rawMessage);
  const known = nexusCode !== undefined ? BY_NEXUS_CODE[nexusCode] : undefined;
  const r = known ?? (local ? clientSideRule(err) : byConnectCode(err.code));
  const family: ErrorFamily = r.category === 'auth' ? 'SDK_AUTH' : r.category === 'data-corrupt' ? 'DATA' : 'NEXUS_INGRESS';
  const code = local
    ? 'NEXUS_TRANSPORT_FAILED'
    : nexusCode ?? `NEXUS_CONNECT_${Code[err.code]?.replace(/([a-z])([A-Z])/g, '$1_$2').toUpperCase() ?? String(err.code)}`;
  return new TrueOpenError(family, code, err.rawMessage || err.message, {
    retriable: r.retriable,
    switchSource: r.switchSource,
    category: r.category,
    details: { connectCode: Code[err.code] ?? err.code, ...dispatchDetails(err) },
    cause: err,
  });
}

/** CosmJS BroadcastTxError, matched by shape so a second copy of @cosmjs/stargate still matches (no instanceof). */
interface BroadcastTxErrorLike {
  readonly code: number;
  readonly codespace: string;
  readonly log: string | undefined;
}

/**
 * Matched on shape alone, deliberately.
 *
 * CosmJS never assigns `this.name`, so the only name available is `constructor.name` -- which a
 * bundler renames whenever it minifies class names (terser and esbuild both do by default). A
 * name test would therefore hold in this repo and quietly stop holding in a consumer's build,
 * taking CHAIN_TX_REJECTED and the retriable sequence-mismatch with it.
 *
 * The shape is specific enough to stand on its own: `codespace` is a Cosmos concept, and the
 * only call site wraps a single signAndBroadcastSync, so nothing else can reach it.
 */
function isBroadcastTxError(e: unknown): e is Error & BroadcastTxErrorLike {
  if (!(e instanceof Error)) return false;
  const o = e as unknown as Record<string, unknown>;
  return typeof o['code'] === 'number' && typeof o['codespace'] === 'string';
}

/**
 * The chain errors of a session-key registration (MsgCreateSession with a key,
 * MsgUpdateSessionKey): codespace, code and the registered description the raw log ends with
 * (node x/task/types/errors.go; the ERR_* names never appear on the wire).
 */
const SESSION_TX_FAILURES: readonly { codespace: string; code: number; text: RegExp; sdkCode: string }[] = [
  // Bad key (owner's, zero, wrong length), expiry outside the registration window, cap above u64.
  { codespace: 'task', code: 1144, text: /(^|: )invalid session key$/, sdkCode: 'CHAIN_SESSION_KEY_INVALID' },
  { codespace: 'task', code: 1145, text: /(^|: )session key expired$/, sdkCode: 'CHAIN_SESSION_KEY_EXPIRED' },
  { codespace: 'task', code: 1146, text: /(^|: )session key spend cap exceeded$/, sdkCode: 'CHAIN_SESSION_KEY_SPEND_CAP_EXCEEDED' },
  // ErrInvalidSessionID wrapped by an update to a session that is neither ACTIVE nor IDLE.
  { codespace: 'task', code: 1105, text: /session cannot update authorization/, sdkCode: 'CHAIN_SESSION_CLOSED' },
  // sdk ErrUnauthorized wrapped by an update whose signer is not the session owner.
  { codespace: 'sdk', code: 4, text: /signer must be session owner/, sdkCode: 'CHAIN_SESSION_NOT_OWNER' },
];

/**
 * The SDK code of a failed session-key transaction, or undefined for any other failure. The
 * code and the raw log text must both match; `codespace` is checked when known (CheckTx), and is
 * unknown for an included transaction (CosmJS IndexedTx carries no codespace).
 */
export function sessionTxFailureCode(code: number, log: string | undefined, codespace?: string): string | undefined {
  const text = (log ?? '').trim();
  const hit = SESSION_TX_FAILURES.find(
    (f) => f.code === code && (codespace === undefined || f.codespace === codespace) && f.text.test(text),
  );
  return hit?.sdkCode;
}

/**
 * True for the refusal a node gives between its start and its next block: sdk code 20
 * (ErrMempoolIsFull) with that text (validator app/check_tx.go). The transaction was not taken and
 * the account sequence is unchanged, so the same bytes can be sent again about one block later.
 * A wrong signature is sdk code 4 and never matches.
 */
export function isNodeStartingError(err: unknown): boolean {
  return isBroadcastTxError(err) && err.codespace === 'sdk' && err.code === 20 && /\bnode has just started\b/.test(err.log ?? '');
}

/**
 * Turns a CheckTx failure (CosmJS `BroadcastTxError`) into `CHAIN_TX_REJECTED`, keeping the
 * codespace, code and log in `details`. The transaction never entered the mempool, so an
 * account sequence mismatch (sdk code 32) is safe to re-sign and retry, and so is a node that
 * takes no transactions at the moment (sdk code 20: its mempool is full, or it has just started,
 * see isNodeStartingError); everything else will be rejected the same way again. A session-key registration failure gets its own code
 * (sessionTxFailureCode), with `details.txFailure: 'CHAIN_TX_REJECTED'`. Other errors are
 * returned unchanged.
 */
export function classifyBroadcastError(err: unknown): unknown {
  if (!isBroadcastTxError(err)) return err;
  const retriable = err.codespace === 'sdk' && (err.code === 32 || err.code === 20);
  const session = sessionTxFailureCode(err.code, err.log, err.codespace);
  return new TrueOpenError(
    'CHAIN_REJECT',
    session ?? 'CHAIN_TX_REJECTED',
    `tx rejected by CheckTx (codespace ${err.codespace}, code ${err.code}): ${err.log ?? ''}`,
    {
      retriable,
      category: 'chain-rejected',
      details: { codespace: err.codespace, code: err.code, log: err.log, ...(session !== undefined ? { txFailure: 'CHAIN_TX_REJECTED' } : {}) },
      cause: err,
    },
  );
}

function dispatchDetails(error: ConnectError): Record<string, unknown> {
  const details = error.findDetails(OpenTaskResponseSchema);
  if (details.length !== 1) return {};
  const d = details[0]!;
  return {
    taskId: d.taskId, status: d.status,
    ...(d.boundBuilder === undefined ? {} : { boundBuilder: d.boundBuilder }),
    ...(d.takeoverActivationHeight === undefined ? {} : { takeoverActivationHeight: d.takeoverActivationHeight }),
    ...(d.dispatchAvailableHeight === undefined ? {} : { dispatchAvailableHeight: d.dispatchAvailableHeight }),
    ...(d.serviceKeyRotationEffectiveHeight === undefined ? {} : { serviceKeyRotationEffectiveHeight: d.serviceKeyRotationEffectiveHeight }),
  };
}
