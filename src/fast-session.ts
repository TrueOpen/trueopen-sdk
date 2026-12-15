import { Code, ConnectError } from '@connectrpc/connect';
import { TrueOpenClient } from './client';
import type {
  FacadeHubReader,
  OpenTaskBuilderResult,
  OpenTaskParams,
  OpenTaskResult,
  OutputStreamEvent,
  StreamOutputParams,
} from './client';
import { hash32Text, strictHash32 } from './codec/hash32';
import { MmrAccumulator } from './codec/mmr';
import { TrueOpenError } from './errors/errors';
import { TaskBuilderAllEndpointsFailedError } from './transport/fan-out-submit';
import { FinishReasonV1 } from './gen/task/v1/evidence_pb.js';
import { OpenTaskStatusV1 } from './gen/nexus/v1/dispatch_pb.js';
import type { TaskBuilderEndpoint } from './hub/stage1-routing';
import { resolveTaskOrderContextWithBuilderSet } from './order/task-order-input';
import type {
  ResolvedTaskOrderContext,
  TaskOrderChainContext,
  TaskOrderIntent,
} from './order/task-order-input';
import { OUTPUT_MMR_DOMAIN } from './output/output-commitment';
import type { OutputStreamVerifierCheckpoint } from './output/output-commitment';
import type { OpenTaskStore } from './order/open-task-store';
import type { ChainClient } from './transport/chain-client';
import { nexusGrpcEndpoint } from './types/hub';
import type { BuilderSetSnapshot, ProfilePricing, ServiceDescriptorRef } from './types/hub';
import type { StreamStateView } from './types/node';
import { secp256k1 } from '@noble/curves/secp256k1';
import { randomBytes } from '@noble/hashes/utils';
import { ecvrfEncodeToCurve } from './codec/ecvrf';
import { toHex } from './util/bytes';

/** Default fresh TTL for cached `latestHeight` / `TaskOrderChainContext` (0ms blocking reads). */
export const DEFAULT_FAST_HEIGHT_TTL_MS = 350;
/** Default stale-while-revalidate ceiling for non-blocking background height refresh (~5-6 blocks). */
export const DEFAULT_FAST_MAX_STALE_HEIGHT_MS = 5_000;
/** Default bounded TTL for cached session state, profile pricing, fee denom, and Builder descriptors. */
export const DEFAULT_FAST_METADATA_TTL_MS = 30_000;
/** Default max wait (`ms`) to acquire the per-session order-sequence mutex (and cold chain-read ceiling). */
export const DEFAULT_FAST_SEQUENCE_LOCK_TIMEOUT_MS = 15_000;
/** Default relative order lifetime window when rebasing heights automatically. */
export const DEFAULT_FAST_ORDER_LIFETIME_BLOCKS = 20n;

/** Minimal per-Builder streaming client interface (satisfied by `TrueOpenClient`). */
export interface FastBuilderStreamClient {
  streamOutput(params: StreamOutputParams): AsyncIterable<OutputStreamEvent>;
  fetchTaskOutput?: TrueOpenClient['fetchTaskOutput'];
}

export interface FastTaskTelemetry {
  readonly taskId: string;
  readonly orderSequence: bigint;
  /** `true` when `orderSequence` and chain context were served synchronously from local cache (`prepMs === 0`). */
  readonly seqCached: boolean;
  /** `true` when an optimistic sequence mismatch was detected and recovered via 1-RTT parallel resync. */
  readonly resyncedSequence: boolean;
  /** Number of accepted Builders across which `SubscribeOutput` was hedged concurrently. */
  readonly buildersFannedOut: number;
  /** Operator address of the Builder that won the VRF draw / first-event race. */
  readonly winningBuilder: string;
  /** Order preparation latency before `openTask` submission (`0` in steady state). */
  readonly prepMs: number;
  /** Wall-clock latency from task start to `openTask` Builder acknowledgement (`ms`). */
  readonly ackMs: number;
  /** Time-to-First-Token (`TTFT`) from task start to first verified output chunk (`ms`). */
  readonly firstChunkMs: number;
  /** Time from `openTask` ack to first verified output chunk (`ms`). */
  readonly ttftFromAckMs: number;
  /** Wall-clock latency from task start to first `recorded: true` confirmation (`ms`), if observed. */
  readonly recordedMs?: number;
  /** Total Time-to-Result (`fin_ms`) from task start to verified `fin` (`ms`). */
  readonly finMs: number;
}

export interface FastWarmupResult {
  readonly sessionId: string;
  readonly latestHeight: bigint;
  readonly nextOrderSequence: bigint;
  readonly builderEndpoints: readonly TaskBuilderEndpoint[];
  readonly warmupMs: number;
}

export interface FastOpenOrderParams {
  readonly order: TaskOrderIntent;
  /**
   * Optional explicit idempotency key; auto-generated via CSPRNG if omitted.
   * Supply an explicit key when retrying after an ambiguous timeout or connection drop so the
   * SDK re-checks whether the original order already landed on chain instead of placing a new one.
   */
  readonly idempotencyKey?: string;
  /** Optional explicit sequence override (for manual RBF); defaults to optimistic cached sequence. */
  readonly orderSequence?: bigint;
  readonly context?: TaskOrderChainContext;
  readonly pricing?: ProfilePricing;
  readonly inputMediaType?: string;
  readonly orderWindow?: OpenTaskParams['orderWindow'];
  readonly ackTimeoutMs?: number;
  readonly signal?: AbortSignal;
}

export interface FastOpenOrderOutcome {
  readonly openResult: OpenTaskResult;
  readonly prepMs: number;
  readonly seqCached: boolean;
  readonly resyncedSequence: boolean;
}

export interface FastStreamTaskParams extends FastOpenOrderParams {
  readonly idleTimeoutMs?: number;
  readonly admissionWait?: StreamOutputParams['admissionWait'];
  readonly finSignaturePolicy?: StreamOutputParams['finSignaturePolicy'];
  readonly ack?: boolean;
  readonly allowUnrecordedFin?: boolean;
  readonly onCheckpoint?: (checkpoint: OutputStreamVerifierCheckpoint) => void | Promise<void>;
  readonly onOpenTask?: (openResult: OpenTaskResult) => void;
  readonly onTelemetry?: (telemetry: FastTaskTelemetry) => void;
}

export interface FastTaskStream extends AsyncIterable<OutputStreamEvent> {
  /** Resolves to the completed task's stage-by-stage latency telemetry once the stream finishes. */
  readonly telemetry: Promise<FastTaskTelemetry>;
}

export interface FastTaskResult {
  readonly taskId: string;
  readonly taskHash: string;
  readonly orderSequence: bigint;
  readonly text: string;
  readonly chunkCount: number;
  readonly attested: boolean;
  readonly recorded: boolean;
  readonly finishReason?: FinishReasonV1;
  readonly openResult: OpenTaskResult;
  readonly telemetry: FastTaskTelemetry;
}

export interface FastInferenceSessionConfig {
  readonly client: TrueOpenClient;
  readonly sessionId: string;
  /** Optional default model profile pre-warmed during `warmup()`. */
  readonly defaultModel?: { readonly modelId: string; readonly profileVersion: number };
  /** Freshness TTL (`ms`) before triggering non-blocking background height refresh (default `350`). */
  readonly heightTtlMs?: number;
  /** Max age (`ms`) allowed for stale-while-revalidate zero-RTT order prep (default `5000`). */
  readonly maxStaleHeightMs?: number;
  /** Bounded TTL (`ms`) for cached session state, profile pricing, fee denom, and Builder descriptors (default `30000`). */
  readonly metadataTtlMs?: number;
  /** Max wait (`ms`) for queued callers waiting on the per-session order-sequence mutex & cold chain reads (default `15000`). */
  readonly orderSequenceLockTimeoutMs?: number;
  /** Optional custom factory for per-Builder `TrueOpenClient` / streaming instances. */
  readonly builderClientFactory?: (builder: OpenTaskBuilderResult) => FastBuilderStreamClient;
  /** Optional pre-seeded initial sequence (e.g. `0n` for a freshly created shielded session). */
  readonly initialOrderSequence?: bigint;
  /** Optional pre-seeded initial session view (avoids initial `querySession` RPC on freshly created sessions). */
  readonly initialSessionState?: StreamStateView;
}

let cryptoJitWarmed = false;

/**
 * Pre-warms V8 TurboFan JIT on `@noble/curves` secp256k1 & Ed25519/ECVRF field arithmetic once per
 * isolate during `FastInferenceSession.warmup()` so Task #1's `SubscribeOutput` envelope signing and
 * `verifyDispatchResultHeader` never pay ~20ms of cold BigInt JIT compilation on the TTFT path.
 */
function warmCryptoJitOnce(): void {
  if (cryptoJitWarmed) return;
  cryptoJitWarmed = true;
  try {
    const priv = new Uint8Array(32).fill(1);
    const pub = secp256k1.getPublicKey(priv, true);
    const msg = new Uint8Array(32).fill(2);
    const acc = new MmrAccumulator(OUTPUT_MMR_DOMAIN);
    for (let i = 0; i < 8; i++) {
      const sigObj = secp256k1.sign(msg, priv, { lowS: true, prehash: false });
      sigObj.recoverPublicKey(msg);
      secp256k1.verify(sigObj.toCompactRawBytes(), msg, pub, { lowS: true, prehash: false, format: 'compact' });
      ecvrfEncodeToCurve(msg, priv);
      acc.append(msg);
    }
  } catch {
    // Best-effort JIT warmup only.
  }
}

function generateIdempotencyKey(): string {
  return `fast-${toHex(randomBytes(16))}`;
}

function isSequenceMismatchError(err: unknown): boolean {
  if (err instanceof TaskBuilderAllEndpointsFailedError) {
    return err.results.some((r) => r.error !== undefined && isSequenceMismatchError(r.error));
  }
  if (err instanceof TrueOpenError) {
    if (
      err.code === 'NEXUS_INGRESS_ORDER_STALE' ||
      err.code === 'NEXUS_INGRESS_ORDER_LOCKED' ||
      err.code === 'NEXUS_INGRESS_TASK_TERMINAL' ||
      err.code === 'NEXUS_INGRESS_ORDER_REPLACEMENT_UNSUPPORTED' ||
      err.code === 'SDK_LOCAL_IDEMPOTENCY_SEQUENCE_CONSUMED'
    ) {
      return true;
    }
  }
  const msg = (err as { message?: string })?.message ?? String(err);
  return /ErrInvalidOrderSequence|invalid order[_ ]sequence|order[_ ]sequence.*(?:mismatch|stale|expected|consumed)|NEXUS_INGRESS_ORDER_STALE|NEXUS_INGRESS_TASK_TERMINAL/i.test(
    msg,
  );
}

function isStaleBoundBuilderPreBroadcastRejection(err: unknown): boolean {
  if (err instanceof TrueOpenError) {
    return (
      err.code === 'NEXUS_INGRESS_SESSION_BOUND_ELSEWHERE' ||
      err.code === 'NEXUS_INGRESS_BUILDER_NOT_BOUND'
    );
  }
  const msg = (err as { message?: string })?.message ?? String(err);
  return /\b(?:NEXUS_INGRESS_SESSION_BOUND_ELSEWHERE|NEXUS_INGRESS_BUILDER_NOT_BOUND)\b/.test(msg);
}

/**
 * Returns `true` for sequence-gap / suspended-dispatch rejections (`R5-SDK-01`) where local
 * optimistic `nextSequence` jumped ahead of an off-chain hole (e.g. an earlier acked order at `N`
 * was abandoned before chain recording) or fell out of sync with the Builder's session ledger.
 * Clearing `this.nextSequence = undefined` lets the next order cold-read `chain.querySession()`
 * and heal without auto-resending the rejected request.
 */
function isSequenceGapRejectionError(err: unknown): boolean {
  if (err instanceof TaskBuilderAllEndpointsFailedError) {
    return err.results.some((r) => r.error !== undefined && isSequenceGapRejectionError(r.error));
  }
  if (err instanceof TrueOpenError) {
    if (
      err.code === 'NEXUS_INGRESS_ORDER_SEQUENCE_CONFLICT' ||
      err.code === 'NEXUS_INGRESS_SESSION_SUSPENDED' ||
      err.code === 'SDK_LOCAL_SEQUENCE_GAP'
    ) {
      return true;
    }
  }
  const msg = (err as { message?: string })?.message ?? String(err);
  return /\b(?:NEXUS_INGRESS_ORDER_SEQUENCE_CONFLICT|NEXUS_INGRESS_SESSION_SUSPENDED)\b/.test(msg);
}

function makeOpenTaskStoreReadError(idemKey: string, cause: unknown): TrueOpenError {
  if (cause instanceof TrueOpenError && cause.code === 'SDK_LOCAL_OPEN_TASK_STORE_FAILED') {
    return cause;
  }
  return new TrueOpenError(
    'SDK_LOCAL',
    'SDK_LOCAL_OPEN_TASK_STORE_FAILED',
    `reading the openTask record for idempotency_key ${JSON.stringify(idemKey)} failed`,
    { cause, retriable: true, details: { idempotencyKey: idemKey } },
  );
}

function attachRecordedIdempotencyKey(err: unknown, idemKey: string): void {
  if (err instanceof TrueOpenError) {
    const cur = err.details;
    if (cur?.['idempotencyKey'] === undefined) {
      (err as { details: Readonly<Record<string, unknown>> }).details = { ...(cur ?? {}), idempotencyKey: idemKey };
    }
  }
}

/**
 * Returns `true` only for ambiguous transport/timeout/internal failures where the Builder may have
 * accepted or broadcast the order before the response was lost (`R4-SDK-03`). Explicit local or
 * server pre-execution rejections return `false` so `rollbackIfTip` preserves in-flight sequences.
 */
function isAmbiguousOpenTaskFailure(err: unknown): boolean {
  if (err instanceof TaskBuilderAllEndpointsFailedError) {
    return err.results.some((r) => r.error !== undefined && isAmbiguousOpenTaskFailure(r.error));
  }
  if (err instanceof TrueOpenError) {
    if (err.family === 'SDK_LOCAL' || err.family === 'SDK_AUTH' || err.family === 'CHAIN_REJECT') {
      return false;
    }
    return (
      err.category === 'transport' ||
      err.category === 'internal' ||
      err.code === 'NEXUS_TRANSPORT_FAILED' ||
      err.code === 'NEXUS_CONNECT_DEADLINE_EXCEEDED' ||
      err.code === 'NEXUS_CONNECT_UNAVAILABLE' ||
      err.code === 'NEXUS_CONNECT_ABORTED' ||
      err.code === 'NEXUS_CONNECT_CANCELED' ||
      err.code === 'NEXUS_CONNECT_UNKNOWN' ||
      err.code === 'NEXUS_CONNECT_INTERNAL' ||
      err.code === 'NEXUS_INGRESS_RECOVERY_EXHAUSTED'
    );
  }
  if (err instanceof ConnectError) {
    return (
      err.code === Code.DeadlineExceeded ||
      err.code === Code.Unavailable ||
      err.code === Code.Aborted ||
      err.code === Code.Canceled ||
      err.code === Code.Unknown ||
      err.code === Code.Internal
    );
  }
  return true;
}

interface SequenceLockWaiter {
  active: boolean;
  readonly grant: () => void;
  readonly cancel: (err: TrueOpenError) => void;
}

function makeFastAbortedError(): TrueOpenError {
  return new TrueOpenError('SDK_LOCAL', 'OUTPUT_STREAM_ABORTED', 'FastInferenceSession task stream aborted');
}

function makeSequenceLockTimeoutError(timeoutMs: number, phase: 'lock' | 'cold-read'): TrueOpenError {
  return new TrueOpenError(
    'SDK_LOCAL',
    'FAST_SESSION_SEQUENCE_LOCK_TIMEOUT',
    phase === 'lock'
      ? `timed out after ${timeoutMs}ms waiting for FastInferenceSession order-sequence lock`
      : `timed out after ${timeoutMs}ms waiting for FastInferenceSession cold chain state read`,
    { retriable: true },
  );
}

function raceWithAbortAndTimeout<T>(
  work: Promise<T>,
  opts: { readonly signal?: AbortSignal; readonly timeoutMs: number; readonly phase: 'lock' | 'cold-read' },
): Promise<T> {
  if (opts.signal?.aborted === true) {
    return Promise.reject(makeFastAbortedError());
  }
  return new Promise<T>((resolve, reject) => {
    let settled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const cleanup = (): void => {
      if (timer !== undefined) {
        clearTimeout(timer);
        timer = undefined;
      }
      opts.signal?.removeEventListener('abort', onAbort);
    };
    const onAbort = (): void => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(makeFastAbortedError());
    };
    opts.signal?.addEventListener('abort', onAbort, { once: true });
    if (Number.isFinite(opts.timeoutMs) && opts.timeoutMs > 0) {
      timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        cleanup();
        reject(makeSequenceLockTimeoutError(opts.timeoutMs, opts.phase));
      }, opts.timeoutMs);
    }
    work.then(
      (val) => {
        if (settled) return;
        settled = true;
        cleanup();
        resolve(val);
      },
      (err: unknown) => {
        if (settled) return;
        settled = true;
        cleanup();
        reject(err);
      },
    );
  });
}

interface TimedCacheEntry<T> {
  readonly value: T;
  readonly atMs: number;
}

const MAX_REMEMBERED_IDEMPOTENCY_KEYS = 1024;

/**
 * First-class ultra-low-latency inference session wrapper around `TrueOpenClient`:
 *
 * 1. **`warmup()`**: pre-resolves all Session `BuilderSet` endpoints (`serviceEndpoint` + `tlsPubkeyHash`),
 *    instantiates & caches per-Builder `TrueOpenClient` instances (sharing warm HTTP/2 transports,
 *    session keys, and `drawCache`), pre-fetches `(latestHeight, nextOrderSequence)` in parallel,
 *    and pre-warms `drawCache` + Builder service keys so `verifyDispatchResultHeader` takes `<2ms`
 *    with **0 chain RPCs on the TTFT critical path**.
 * 2. **Zero-RTT Steady-State Order Prep**: caches `latestHeight` & `TaskOrderChainContext` with
 *    non-blocking stale-while-revalidate refresh (`heightTtlMs = 350ms`, `maxStaleHeightMs = 5000ms`),
 *    bounded metadata TTL (`metadataTtlMs = 30000ms`), serialized async mutex around `orderSequence`
 *    allocation & `openTask` broadcast, plus automatic sequence/metadata staleness recovery.
 * 3. **Multi-Builder Hedged Pre-Record Streaming (`streamTask` / `runTask`)**: fans out
 *    `bc.streamOutput({ sessionId, taskId, beforeRecord: openRes, signal })` in parallel across ALL
 *    accepted Builders in `openRes.builders`; whichever Builder won the VRF draw and emits the first
 *    verified output event wins immediately and aborts all idle sibling streams, with automatic
 *    mid-stream failover and `fetchTaskOutput` recovery.
 */
export class FastInferenceSession {
  readonly client: TrueOpenClient;
  readonly sessionId: string;

  private readonly defaultModel: { readonly modelId: string; readonly profileVersion: number } | undefined;
  private readonly heightTtlMs: number;
  private readonly maxStaleHeightMs: number;
  private readonly metadataTtlMs: number;
  private readonly orderSequenceLockTimeoutMs: number;
  private readonly customBuilderClientFactory:
    | ((builder: OpenTaskBuilderResult) => FastBuilderStreamClient)
    | undefined;

  private readonly builderClients = new Map<string, FastBuilderStreamClient>();
  private readonly cachedPricing = new Map<string, TimedCacheEntry<ProfilePricing>>();
  private readonly cachedDescriptors = new Map<string, TimedCacheEntry<ServiceDescriptorRef>>();
  private readonly idempotencySequences = new Map<string, bigint>();
  private resolvedBuilderEndpoints: TaskBuilderEndpoint[] = [];

  private nextSequence: bigint | undefined;
  private cachedSession: TimedCacheEntry<StreamStateView> | undefined;
  private cachedHeight: { readonly height: bigint; readonly atMs: number } | undefined;
  private cachedContext: TaskOrderChainContext | undefined;
  private cachedBuilderSet: BuilderSetSnapshot | undefined;
  private cachedFeeDenom: TimedCacheEntry<string> | undefined;

  private orderSequenceLockHeld = false;
  private readonly orderSequenceWaiters: SequenceLockWaiter[] = [];
  private backgroundRefreshP: Promise<void> | undefined;
  private warmupP: Promise<FastWarmupResult> | undefined;
  private fastOrderClient: TrueOpenClient | undefined;
  private _lastTelemetry: FastTaskTelemetry | undefined;

  constructor(config: FastInferenceSessionConfig) {
    strictHash32('session_id', config.sessionId);
    const heightTtlMs = config.heightTtlMs ?? DEFAULT_FAST_HEIGHT_TTL_MS;
    const maxStaleHeightMs = config.maxStaleHeightMs ?? DEFAULT_FAST_MAX_STALE_HEIGHT_MS;
    const metadataTtlMs = config.metadataTtlMs ?? DEFAULT_FAST_METADATA_TTL_MS;
    const orderSequenceLockTimeoutMs =
      config.orderSequenceLockTimeoutMs ?? DEFAULT_FAST_SEQUENCE_LOCK_TIMEOUT_MS;
    if (!Number.isFinite(heightTtlMs) || heightTtlMs <= 0) {
      throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_CONFIG_INVALID', 'heightTtlMs must be a positive finite number');
    }
    if (!Number.isFinite(maxStaleHeightMs) || maxStaleHeightMs < heightTtlMs) {
      throw new TrueOpenError(
        'SDK_LOCAL',
        'SDK_LOCAL_CONFIG_INVALID',
        'maxStaleHeightMs must be finite and >= heightTtlMs',
      );
    }
    if (!Number.isFinite(metadataTtlMs) || metadataTtlMs <= 0) {
      throw new TrueOpenError(
        'SDK_LOCAL',
        'SDK_LOCAL_CONFIG_INVALID',
        'metadataTtlMs must be a positive finite number',
      );
    }
    if (!Number.isFinite(orderSequenceLockTimeoutMs) || orderSequenceLockTimeoutMs <= 0) {
      throw new TrueOpenError(
        'SDK_LOCAL',
        'SDK_LOCAL_CONFIG_INVALID',
        'orderSequenceLockTimeoutMs must be a positive finite number',
      );
    }

    this.client = config.client;
    this.sessionId = config.sessionId;
    this.defaultModel = config.defaultModel;
    this.heightTtlMs = heightTtlMs;
    this.maxStaleHeightMs = maxStaleHeightMs;
    this.metadataTtlMs = metadataTtlMs;
    this.orderSequenceLockTimeoutMs = orderSequenceLockTimeoutMs;
    this.customBuilderClientFactory = config.builderClientFactory;

    if (config.initialOrderSequence !== undefined) {
      this.nextSequence = config.initialOrderSequence;
    }
    if (config.initialSessionState !== undefined) {
      this.cachedSession = { value: config.initialSessionState, atMs: Date.now() };
      if (this.nextSequence === undefined) {
        this.nextSequence = config.initialSessionState.nextExpectedSequence;
      }
    }
  }

  /** Telemetry recorded by the most recently completed `streamTask` / `runTask` execution. */
  get lastTelemetry(): FastTaskTelemetry | undefined {
    return this._lastTelemetry;
  }

  /** Current optimistic next `orderSequence` if initialized. */
  get peekNextOrderSequence(): bigint | undefined {
    return this.nextSequence;
  }

  /**
   * Immediately invalidates all cached session state, profile pricing, Builder descriptors,
   * per-Builder client instances, and cached chain context/height so the next task re-fetches
   * authoritative chain state.
   */
  invalidateCache(): void {
    this.cachedSession = undefined;
    this.cachedPricing.clear();
    this.cachedDescriptors.clear();
    this.builderClients.clear();
    this.resolvedBuilderEndpoints = [];
    this.cachedHeight = undefined;
    this.cachedBeacon = undefined;
    this.cachedContext = undefined;
    this.cachedBuilderSet = undefined;
    this.cachedFeeDenom = undefined;
    const maybeBase = this.client as unknown as { invalidateChainReadCache?: () => void };
    maybeBase.invalidateChainReadCache?.();
    const maybeFast = this.fastOrderClient as unknown as { invalidateChainReadCache?: () => void } | undefined;
    maybeFast?.invalidateChainReadCache?.();
  }

  /**
   * Resets the optimistic local `nextSequence` cursor alongside cached metadata so the next order
   * performs a cold `querySession` read to heal after an unrecorded/expired off-chain order.
   */
  resetOrderSequence(): void {
    this.nextSequence = undefined;
    this.invalidateCache();
  }

  /** Disposes cached per-Builder clients, session metadata caches, and rejects queued sequence-lock waiters. */
  close(): void {
    this.invalidateCache();
    const waiters = this.orderSequenceWaiters.splice(0, this.orderSequenceWaiters.length);
    if (waiters.length > 0) {
      const err = makeFastAbortedError();
      for (const w of waiters) {
        w.cancel(err);
      }
    }
  }

  private withOrderSequenceLock<T>(
    fn: () => Promise<T>,
    options?: { readonly signal?: AbortSignal; readonly timeoutMs?: number },
  ): Promise<T> {
    if (options?.signal?.aborted === true) {
      return Promise.reject(makeFastAbortedError());
    }
    const release = (): void => {
      while (this.orderSequenceWaiters.length > 0) {
        const next = this.orderSequenceWaiters.shift()!;
        if (next.active) {
          next.grant();
          return;
        }
      }
      this.orderSequenceLockHeld = false;
    };
    if (!this.orderSequenceLockHeld) {
      this.orderSequenceLockHeld = true;
      let p: Promise<T>;
      try {
        p = fn();
      } catch (err) {
        release();
        return Promise.reject(err);
      }
      return p.finally(release);
    }

    const timeoutMs = options?.timeoutMs ?? this.orderSequenceLockTimeoutMs;
    return new Promise<void>((resolve, reject) => {
      let timer: ReturnType<typeof setTimeout> | undefined;
      const cleanup = (): void => {
        if (timer !== undefined) {
          clearTimeout(timer);
          timer = undefined;
        }
        options?.signal?.removeEventListener('abort', onAbort);
      };
      const removeWaiter = (): void => {
        const idx = this.orderSequenceWaiters.indexOf(waiter);
        if (idx >= 0) {
          this.orderSequenceWaiters.splice(idx, 1);
        }
      };
      const onAbort = (): void => {
        if (!waiter.active) return;
        waiter.active = false;
        removeWaiter();
        cleanup();
        reject(makeFastAbortedError());
      };
      const waiter: SequenceLockWaiter = {
        active: true,
        grant: () => {
          if (!waiter.active) return;
          waiter.active = false;
          cleanup();
          resolve();
        },
        cancel: (err: TrueOpenError) => {
          if (!waiter.active) return;
          waiter.active = false;
          cleanup();
          reject(err);
        },
      };
      options?.signal?.addEventListener('abort', onAbort, { once: true });
      if (Number.isFinite(timeoutMs) && timeoutMs > 0) {
        timer = setTimeout(() => {
          if (!waiter.active) return;
          waiter.active = false;
          removeWaiter();
          cleanup();
          reject(makeSequenceLockTimeoutError(timeoutMs, 'lock'));
        }, timeoutMs);
      }
      this.orderSequenceWaiters.push(waiter);
    }).then(
      () =>
        Promise.resolve()
          .then(fn)
          .finally(release),
    );
  }

  private rememberIdempotencySequence(idempotencyKey: string, sequence: bigint): void {
    if (this.idempotencySequences.has(idempotencyKey)) {
      this.idempotencySequences.delete(idempotencyKey);
    } else if (this.idempotencySequences.size >= MAX_REMEMBERED_IDEMPOTENCY_KEYS) {
      const oldest = this.idempotencySequences.keys().next().value;
      if (oldest !== undefined) this.idempotencySequences.delete(oldest);
    }
    this.idempotencySequences.set(idempotencyKey, sequence);
  }

  private lookupRecordedIdempotencySequence(
    submitClient: TrueOpenClient,
    idempotencyKey: string,
  ): bigint | undefined | Promise<bigint | undefined> {
    const local = this.idempotencySequences.get(idempotencyKey);
    if (local !== undefined) return local;
    const store =
      (submitClient as unknown as { openTaskStore?: OpenTaskStore }).openTaskStore ??
      this.client.config?.openTaskStore;
    if (store === undefined) return undefined;
    const extract = (rec: Awaited<ReturnType<OpenTaskStore['get']>>): bigint | undefined => {
      if (
        rec !== undefined &&
        typeof rec === 'object' &&
        rec !== null &&
        rec.sessionId === this.sessionId &&
        typeof rec.orderSequence === 'string' &&
        /^[0-9]+$/.test(rec.orderSequence)
      ) {
        const parsed = BigInt(rec.orderSequence);
        this.rememberIdempotencySequence(idempotencyKey, parsed);
        return parsed;
      }
      return undefined;
    };
    try {
      const maybePromise = store.get(idempotencyKey);
      if (
        maybePromise !== undefined &&
        typeof (maybePromise as PromiseLike<unknown>).then === 'function'
      ) {
        return Promise.resolve(maybePromise).then(extract, (cause: unknown) => {
          throw makeOpenTaskStoreReadError(idempotencyKey, cause);
        });
      }
      return extract(maybePromise as Exclude<typeof maybePromise, Promise<unknown>>);
    } catch (cause) {
      throw makeOpenTaskStoreReadError(idempotencyKey, cause);
    }
  }

  private getFreshSession(nowMs = Date.now()): StreamStateView | undefined {
    if (this.cachedSession === undefined) return undefined;
    if (nowMs - this.cachedSession.atMs > this.metadataTtlMs) {
      this.cachedSession = undefined;
      return undefined;
    }
    return this.cachedSession.value;
  }

  private getFreshFeeDenom(nowMs = Date.now()): string | undefined {
    if (this.cachedFeeDenom === undefined) return undefined;
    if (nowMs - this.cachedFeeDenom.atMs > this.metadataTtlMs) {
      this.cachedFeeDenom = undefined;
      return undefined;
    }
    return this.cachedFeeDenom.value;
  }

  private getFreshPricing(profileKey: string, nowMs = Date.now()): ProfilePricing | undefined {
    const entry = this.cachedPricing.get(profileKey);
    if (entry === undefined) return undefined;
    if (nowMs - entry.atMs > this.metadataTtlMs) {
      this.cachedPricing.delete(profileKey);
      return undefined;
    }
    return entry.value;
  }

  private getFreshDescriptor(addr: string, nowMs = Date.now()): ServiceDescriptorRef | undefined {
    const entry = this.cachedDescriptors.get(addr);
    if (entry === undefined) return undefined;
    if (nowMs - entry.atMs > this.metadataTtlMs) {
      this.cachedDescriptors.delete(addr);
      return undefined;
    }
    return entry.value;
  }

  private setCachedDescriptor(addr: string, ref: ServiceDescriptorRef, nowMs = Date.now()): void {
    const prev = this.cachedDescriptors.get(addr)?.value;
    if (prev !== undefined) {
      const prevEp = nexusGrpcEndpoint(prev);
      const nextEp = nexusGrpcEndpoint(ref);
      if (
        prevEp?.uri !== nextEp?.uri ||
        (prevEp?.tlsPubkeyHash ?? '') !== (nextEp?.tlsPubkeyHash ?? '')
      ) {
        const prefix = `${addr}|`;
        for (const k of [...this.builderClients.keys()]) {
          if (k.startsWith(prefix)) this.builderClients.delete(k);
        }
      }
    }
    this.cachedDescriptors.set(addr, { value: ref, atMs: nowMs });
  }

  /**
   * Pre-warms all Session `BuilderSet` endpoints, per-Builder `TrueOpenClient` instances, HTTP/2
   * connections, `(latestHeight, nextOrderSequence)`, and `drawCache` + Builder service keys in parallel.
   */
  async warmup(): Promise<FastWarmupResult> {
    if (this.warmupP !== undefined) return this.warmupP;
    const run = this.executeWarmup();
    this.warmupP = run;
    try {
      return await run;
    } finally {
      if (this.warmupP === run) this.warmupP = undefined;
    }
  }

  private effectiveHub(forceFresh = false): FacadeHubReader | undefined {
    const rawHub = this.client.config?.hub;
    if (rawHub === undefined || forceFresh) return rawHub;
    const orderHub = (this.client as unknown as { orderHub?: Partial<FacadeHubReader> }).orderHub;
    const self = this;
    return new Proxy(rawHub, {
      get(target, prop, receiver) {
        if (prop === 'getBeacon' && typeof target.getBeacon === 'function') {
          return async (height: bigint) => {
            if (self.cachedBeacon !== undefined && self.cachedBeacon.height === height) {
              return self.cachedBeacon.view;
            }
            const view = await target.getBeacon!(height);
            self.cachedBeacon = { height, view };
            return view;
          };
        }
        if (orderHub !== undefined && prop in orderHub) {
          const cachedFn = Reflect.get(orderHub, prop, orderHub);
          if (typeof cachedFn === 'function') return cachedFn.bind(orderHub);
        }
        const val = Reflect.get(target, prop, target);
        return typeof val === 'function' ? val.bind(target) : val;
      },
    });
  }

  private cachedBeacon: { height: bigint; view: Awaited<ReturnType<NonNullable<FacadeHubReader['getBeacon']>>> } | undefined;

  private async executeWarmup(): Promise<FastWarmupResult> {
    const t0 = performance.now();
    warmCryptoJitOnce();
    const cfg = this.client.config;
    const hub = this.effectiveHub(false);
    const chain = cfg?.chain;

    const warmSession = this.getFreshSession();
    const sessionPromise: Promise<StreamStateView | undefined> =
      warmSession !== undefined
        ? Promise.resolve(warmSession)
        : chain !== undefined
          ? chain.querySession(this.sessionId).catch(() => undefined)
          : Promise.resolve(undefined);

    const resolvedPromise: Promise<ResolvedTaskOrderContext | undefined> =
      hub !== undefined
        ? resolveTaskOrderContextWithBuilderSet(hub, cfg.chainId).catch(() => undefined)
        : Promise.resolve(undefined);

    const heightPromise: Promise<bigint | undefined> =
      hub !== undefined ? hub.getLatestHeight().catch(() => undefined) : Promise.resolve(undefined);

    const feeDenomPromise: Promise<string | undefined> =
      typeof this.client.resolveFeeDenom === 'function'
        ? this.client.resolveFeeDenom().catch(() => undefined)
        : Promise.resolve(undefined);

    const model = this.defaultModel;
    const profilePromise: Promise<ProfilePricing | undefined> =
      model !== undefined && hub?.getProfile !== undefined
        ? hub
            .getProfile(model.modelId, BigInt(model.profileVersion))
            .then((p) => p.pricing)
            .catch(() => undefined)
        : Promise.resolve(undefined);

    const [session, resolved, rawHeight, feeDenom, pricing] = await Promise.all([
      sessionPromise,
      resolvedPromise,
      heightPromise,
      feeDenomPromise,
      profilePromise,
    ]);

    const nowMs = Date.now();
    if (session !== undefined) {
      if (warmSession === undefined) {
        this.cachedSession = { value: session, atMs: nowMs };
      }
      if (this.nextSequence === undefined) {
        this.nextSequence = session.nextExpectedSequence;
      }
    }
    if (feeDenom !== undefined) {
      this.cachedFeeDenom = { value: feeDenom, atMs: nowMs };
    }
    if (model !== undefined && pricing !== undefined) {
      this.cachedPricing.set(`${model.modelId}:${model.profileVersion}`, { value: pricing, atMs: nowMs });
    }

    const latestHeight = resolved?.context.latestHeight ?? rawHeight ?? 0n;
    if (latestHeight > 0n) {
      this.cachedHeight = { height: latestHeight, atMs: nowMs };
      (this.client as unknown as { registeredKeys?: { observeHeight?: (h: bigint) => void } }).registeredKeys?.observeHeight?.(latestHeight);
    }
    if (resolved !== undefined) {
      this.cachedContext = resolved.context;
      this.cachedBuilderSet = resolved.builderSet;
    }

    // Resolve all BuilderSet member descriptors concurrently and instantiate warm per-Builder clients.
    const builderSetMembers =
      resolved?.builderSet.builders
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean) ?? [];
    if (session?.boundBuilder && !builderSetMembers.includes(session.boundBuilder)) {
      builderSetMembers.unshift(session.boundBuilder);
    }

    const endpoints: TaskBuilderEndpoint[] = [];
    if (hub !== undefined && builderSetMembers.length > 0) {
      const descResults = await Promise.all(
        builderSetMembers.map(async (address, idx) => {
          try {
            const ref = await hub.getServiceDescriptor(address);
            this.setCachedDescriptor(address, ref, Date.now());
            const ep = nexusGrpcEndpoint(ref);
            if (!ep || ep.uri === '') return undefined;
            return {
              address,
              rank: idx + 1,
              serviceEndpoint: ep.uri,
              tlsPubkeyHash: ep.tlsPubkeyHash ?? '',
            } satisfies TaskBuilderEndpoint;
          } catch {
            return undefined;
          }
        }),
      );
      for (const ep of descResults) {
        if (ep !== undefined) {
          endpoints.push(ep);
          this.getOrCreateBuilderClient({
            address: ep.address,
            rank: ep.rank,
            serviceEndpoint: ep.serviceEndpoint,
            tlsPubkeyHash: ep.tlsPubkeyHash ?? '',
          });
        }
      }
    }
    this.resolvedBuilderEndpoints = endpoints;

    await Promise.all([
      endpoints.length > 0 && typeof this.client.prewarmTaskBuilders === 'function'
        ? this.client.prewarmTaskBuilders(endpoints)
        : Promise.resolve(),
      builderSetMembers.length > 0 && typeof this.client.warmDispatchDraw === 'function'
        ? this.client.warmDispatchDraw({
            builders: builderSetMembers,
            ...(latestHeight > 0n ? { earliestSubmitHeight: latestHeight } : {}),
          })
        : Promise.resolve(),
    ]);

    return {
      sessionId: this.sessionId,
      latestHeight,
      nextOrderSequence: this.nextSequence ?? 0n,
      builderEndpoints: endpoints,
      warmupMs: Math.max(0, Math.round(performance.now() - t0)),
    };
  }

  private getOrCreateBuilderClient(builder: OpenTaskBuilderResult): FastBuilderStreamClient {
    const key = `${builder.address}|${builder.serviceEndpoint}|${builder.tlsPubkeyHash}`;
    let existing = this.builderClients.get(key);
    if (existing !== undefined) return existing;

    if (this.customBuilderClientFactory !== undefined) {
      existing = this.customBuilderClientFactory(builder);
    } else if (typeof this.client.forBuilder === 'function') {
      existing = this.client.forBuilder(builder.serviceEndpoint, builder.tlsPubkeyHash);
    } else {
      existing = this.client;
    }
    this.builderClients.set(key, existing);
    return existing;
  }

  /**
   * Builds an internal zero-RTT order-submission facade sharing `this.client`'s keys, nonces, and
   * drawCache so steady-state `openTask` uses cached `(session, BuilderSet, businessDenom, latestHeight)`
   * without blocking on chain REST queries. Falls back to `this.client` directly whenever
   * `this.client.openTask` is a custom/mocked override.
   */
  private getOrderSubmitClient(): TrueOpenClient {
    if (
      !(this.client instanceof TrueOpenClient) ||
      this.client.openTask !== TrueOpenClient.prototype.openTask
    ) {
      return this.client;
    }
    if (this.fastOrderClient !== undefined) {
      return this.fastOrderClient;
    }

    const baseCfg = this.client.config;
    const rawChain = baseCfg.chain;
    const rawHub = baseCfg.hub;

    const fastChainOverrides: Partial<ChainClient> = {
      querySession: async (sid: string): Promise<StreamStateView> => {
        if (sid === this.sessionId) {
          const freshCached = this.getFreshSession();
          if (freshCached !== undefined) {
            return freshCached;
          }
        }
        const fresh = await rawChain.querySession(sid);
        if (sid === this.sessionId) this.cachedSession = { value: fresh, atMs: Date.now() };
        return fresh;
      },
    };
    const fastChain: ChainClient = new Proxy(rawChain, {
      get(target, prop, receiver) {
        if (Object.prototype.hasOwnProperty.call(fastChainOverrides, prop)) {
          return Reflect.get(fastChainOverrides, prop, receiver);
        }
        const val = Reflect.get(target, prop, target);
        return typeof val === 'function' ? val.bind(target) : val;
      },
    });

    const fastHubOverrides: Partial<FacadeHubReader> | undefined =
      rawHub === undefined
        ? undefined
        : {
            getLatestHeight: async (): Promise<bigint> => {
              const nowMs = Date.now();
              if (this.cachedHeight !== undefined && nowMs - this.cachedHeight.atMs <= this.maxStaleHeightMs) {
                if (nowMs - this.cachedHeight.atMs > this.heightTtlMs) {
                  this.triggerBackgroundRefresh();
                }
                (this.client as unknown as { registeredKeys?: { observeHeight?: (h: bigint) => void } }).registeredKeys?.observeHeight?.(this.cachedHeight.height);
                return this.cachedHeight.height;
              }
              const h = await rawHub.getLatestHeight();
              this.cachedHeight = { height: h, atMs: Date.now() };
              (this.client as unknown as { registeredKeys?: { observeHeight?: (h: bigint) => void } }).registeredKeys?.observeHeight?.(h);
              return h;
            },
            getBuilderSetAtHeight: async (height: bigint): Promise<BuilderSetSnapshot> => {
              if (
                this.cachedBuilderSet !== undefined &&
                this.cachedContext !== undefined &&
                height === this.cachedContext.sessionAnchorHeight
              ) {
                return this.cachedBuilderSet;
              }
              const bs = await rawHub.getBuilderSetAtHeight(height);
              this.cachedBuilderSet = bs;
              return bs;
            },
            ...(typeof rawHub.getBusinessDenom === 'function'
              ? {
                  getBusinessDenom: async (): Promise<string> => {
                    const cachedDenom = this.getFreshFeeDenom();
                    if (cachedDenom !== undefined) return cachedDenom;
                    const d = await rawHub.getBusinessDenom!();
                    this.cachedFeeDenom = { value: d, atMs: Date.now() };
                    return d;
                  },
                }
              : {}),
            getServiceDescriptor: async (addr: string, pt?: string): Promise<ServiceDescriptorRef> => {
              if (pt === undefined || pt === 'PARTICIPANT_TYPE_BUILDER') {
                const cachedDesc = this.getFreshDescriptor(addr);
                if (cachedDesc !== undefined) return cachedDesc;
              }
              const freshDesc = await rawHub.getServiceDescriptor(addr, pt);
              if (pt === undefined || pt === 'PARTICIPANT_TYPE_BUILDER') {
                this.setCachedDescriptor(addr, freshDesc, Date.now());
              }
              return freshDesc;
            },
          };
    const fastHub: FacadeHubReader | undefined =
      rawHub === undefined || fastHubOverrides === undefined
        ? undefined
        : new Proxy(rawHub, {
            get(target, prop, receiver) {
              if (Object.prototype.hasOwnProperty.call(fastHubOverrides, prop)) {
                return Reflect.get(fastHubOverrides, prop, receiver);
              }
              const val = Reflect.get(target, prop, target);
              return typeof val === 'function' ? val.bind(target) : val;
            },
          });

    // Share base client's drawCache/registeredKeys/sessionGrants/readCache directly without calling
    // ingressTransportFactory('', ''), which rejects empty URIs under real nexusIngressTransport.
    const src = this.client as unknown as {
      readCache: unknown;
      drawCache: unknown;
      registeredKeys: unknown;
      sessionGrants: unknown;
      openTaskStore: unknown;
      prewarmedServiceKeys: unknown;
    };
    const internals = {
      readCache: src.readCache,
      drawCache: src.drawCache,
      registeredKeys: src.registeredKeys,
      sessionGrants: src.sessionGrants,
      openTaskStore: src.openTaskStore,
      prewarmedServiceKeys: src.prewarmedServiceKeys,
    };
    this.fastOrderClient = new TrueOpenClient(
      {
        ...baseCfg,
        chain: fastChain,
        ...(fastHub !== undefined ? { hub: fastHub } : {}),
        chainReadCache: baseCfg.chainReadCache ?? true,
        ingressTransport: baseCfg.ingressTransport,
      },
      internals as never,
    );
    return this.fastOrderClient;
  }

  private triggerBackgroundRefresh(): void {
    if (this.backgroundRefreshP !== undefined) return;
    const cfg = this.client.config;
    const hub = this.effectiveHub(false);
    const chain = cfg?.chain;
    if (hub === undefined && chain === undefined) return;

    const nowMs = Date.now();
    const halfMetaTtl = this.metadataTtlMs / 2;
    const shouldRefreshSession =
      chain !== undefined &&
      (this.cachedSession === undefined || nowMs - this.cachedSession.atMs > halfMetaTtl);

    const stalePricingKeys: string[] = [];
    if (hub?.getProfile !== undefined) {
      for (const [key, entry] of this.cachedPricing.entries()) {
        if (nowMs - entry.atMs > halfMetaTtl) stalePricingKeys.push(key);
      }
    }

    const staleDescriptorAddrs: string[] = [];
    if (hub !== undefined) {
      for (const [addr, entry] of this.cachedDescriptors.entries()) {
        if (nowMs - entry.atMs > halfMetaTtl) staleDescriptorAddrs.push(addr);
      }
    }

    const tasks: Promise<void>[] = [];
    if (hub !== undefined) {
      tasks.push(
        resolveTaskOrderContextWithBuilderSet(hub, cfg.chainId)
          .then((resolved) => {
            const refreshedAt = Date.now();
            this.cachedHeight = { height: resolved.context.latestHeight, atMs: refreshedAt };
            (this.client as unknown as { registeredKeys?: { observeHeight?: (h: bigint) => void } }).registeredKeys?.observeHeight?.(resolved.context.latestHeight);
            this.cachedContext = resolved.context;
            this.cachedBuilderSet = resolved.builderSet;
          })
          .catch(() => undefined),
      );
    }
    if (shouldRefreshSession && chain !== undefined) {
      tasks.push(
        chain
          .querySession(this.sessionId)
          .then((freshSession) => {
            this.cachedSession = { value: freshSession, atMs: Date.now() };
          })
          .catch(() => undefined),
      );
    }
    if (hub?.getProfile !== undefined) {
      for (const key of stalePricingKeys) {
        const sep = key.lastIndexOf(':');
        if (sep <= 0) continue;
        const modelId = key.slice(0, sep);
        const profileVersion = Number(key.slice(sep + 1));
        if (!Number.isSafeInteger(profileVersion)) continue;
        tasks.push(
          hub
            .getProfile(modelId, BigInt(profileVersion))
            .then((prof) => {
              this.cachedPricing.set(key, { value: prof.pricing, atMs: Date.now() });
            })
            .catch(() => undefined),
        );
      }
    }
    if (hub !== undefined) {
      for (const addr of staleDescriptorAddrs) {
        tasks.push(
          hub
            .getServiceDescriptor(addr)
            .then((ref) => {
              this.setCachedDescriptor(addr, ref, Date.now());
            })
            .catch(() => undefined),
        );
      }
    }

    const p = Promise.all(tasks)
      .then(() => undefined)
      .finally(() => {
        this.backgroundRefreshP = undefined;
      });
    this.backgroundRefreshP = p;
  }

  private tryPrepareOrderSync(
    params: FastStreamTaskParams,
    recordedIdempotencySeq?: bigint,
  ):
    | {
        readonly orderSequence: bigint;
        readonly context?: TaskOrderChainContext;
        readonly pricing?: ProfilePricing;
        readonly seqCached: true;
        readonly allocatedNewSequence: boolean;
      }
    | undefined {
    const nowMs = Date.now();
    const explicitOrRecordedSeq = params.orderSequence ?? recordedIdempotencySeq;
    if (this.nextSequence === undefined && explicitOrRecordedSeq === undefined) {
      return undefined;
    }

    const explicitCtx = params.context;
    let useContext: TaskOrderChainContext | undefined = explicitCtx;
    if (useContext === undefined) {
      if (this.cachedHeight === undefined) return undefined;
      const ageMs = nowMs - this.cachedHeight.atMs;
      if (ageMs > this.maxStaleHeightMs) return undefined;
      if (ageMs > this.heightTtlMs) {
        this.triggerBackgroundRefresh();
      }
      if (this.cachedContext !== undefined) {
        useContext = {
          ...this.cachedContext,
          latestHeight: this.cachedHeight.height,
        };
      }
    }

    // If this client is a real TrueOpenClient requiring profile pricing and we don't have fresh metadata yet,
    // let the cold path fetch and cache it once so steady-state task #2+ is 0ms within metadataTtlMs.
    const profileKey = `${params.order.modelId}:${params.order.profileVersion}`;
    const pricing = params.pricing ?? this.getFreshPricing(profileKey, nowMs);
    const hadCachedSessionBeforeCheck = this.cachedSession !== undefined;
    const freshSession = this.getFreshSession(nowMs);
    if (hadCachedSessionBeforeCheck && freshSession === undefined) {
      return undefined;
    }
    const needsRealClientReads =
      this.client instanceof TrueOpenClient &&
      this.client.openTask === TrueOpenClient.prototype.openTask;
    if (needsRealClientReads && (useContext === undefined || pricing === undefined || freshSession === undefined)) {
      return undefined;
    }

    const orderSequence = explicitOrRecordedSeq ?? this.nextSequence!;
    const allocatedNewSequence = explicitOrRecordedSeq === undefined;
    if (allocatedNewSequence) {
      this.nextSequence = orderSequence + 1n;
    }

    return {
      orderSequence,
      ...(useContext !== undefined ? { context: useContext } : {}),
      ...(pricing !== undefined ? { pricing } : {}),
      seqCached: true,
      allocatedNewSequence,
    };
  }

  private async prepareOrderColdOrResync(
    params: FastStreamTaskParams,
    forceResync: boolean,
    recordedIdempotencySeq?: bigint,
  ): Promise<{
    readonly orderSequence: bigint;
    readonly context?: TaskOrderChainContext;
    readonly pricing?: ProfilePricing;
    readonly seqCached: boolean;
    readonly allocatedNewSequence: boolean;
  }> {
    const nowMs = Date.now();
    const cfg = this.client.config;
    const hub = this.effectiveHub(forceResync);
    const chain = cfg?.chain;
    const profileKey = `${params.order.modelId}:${params.order.profileVersion}`;
    const explicitOrRecordedSeq = forceResync ? params.orderSequence : (params.orderSequence ?? recordedIdempotencySeq);

    const needSession =
      forceResync ||
      (explicitOrRecordedSeq === undefined && this.nextSequence === undefined) ||
      this.getFreshSession(nowMs) === undefined;
    const needContext = forceResync || params.context === undefined;
    const needPricing =
      params.pricing === undefined &&
      (forceResync || this.getFreshPricing(profileKey, nowMs) === undefined) &&
      hub?.getProfile !== undefined;

    const coldReadTimeoutMs =
      params.ackTimeoutMs !== undefined && Number.isFinite(params.ackTimeoutMs) && params.ackTimeoutMs > 0
        ? Math.min(this.orderSequenceLockTimeoutMs, params.ackTimeoutMs)
        : this.orderSequenceLockTimeoutMs;

    const [freshSession, freshResolved, freshHeight, freshPricing] = await raceWithAbortAndTimeout(
      Promise.all([
        needSession && chain !== undefined ? chain.querySession(this.sessionId).catch(() => undefined) : Promise.resolve(undefined),
        needContext && hub !== undefined
          ? resolveTaskOrderContextWithBuilderSet(hub, cfg.chainId).catch(() => undefined)
          : Promise.resolve(undefined),
        needContext && hub !== undefined ? hub.getLatestHeight().catch(() => undefined) : Promise.resolve(undefined),
        needPricing && hub?.getProfile !== undefined
          ? hub
              .getProfile(params.order.modelId, BigInt(params.order.profileVersion))
              .then((p) => p.pricing)
              .catch(() => undefined)
          : Promise.resolve(undefined),
      ]),
      {
        ...(params.signal !== undefined ? { signal: params.signal } : {}),
        timeoutMs: coldReadTimeoutMs,
        phase: 'cold-read',
      },
    );

    const readDoneMs = Date.now();
    if (freshSession !== undefined) {
      this.cachedSession = { value: freshSession, atMs: readDoneMs };
      const chainNext = freshSession.nextExpectedSequence;
      if (forceResync || this.nextSequence === undefined || chainNext > this.nextSequence) {
        this.nextSequence = chainNext;
      }
    } else if (this.nextSequence === undefined) {
      this.nextSequence = 0n;
    }

    const latestH = freshResolved?.context.latestHeight ?? freshHeight;
    if (latestH !== undefined) {
      this.cachedHeight = { height: latestH, atMs: readDoneMs };
    }
    if (freshResolved !== undefined) {
      this.cachedContext = freshResolved.context;
      this.cachedBuilderSet = freshResolved.builderSet;
    }
    if (freshPricing !== undefined) {
      this.cachedPricing.set(profileKey, { value: freshPricing, atMs: readDoneMs });
    }

    const orderSequence = explicitOrRecordedSeq ?? this.nextSequence!;
    const allocatedNewSequence = explicitOrRecordedSeq === undefined;
    if (allocatedNewSequence) {
      this.nextSequence = orderSequence + 1n;
    }
    const context = params.context ?? this.cachedContext;
    const pricing = params.pricing ?? this.getFreshPricing(profileKey, readDoneMs);

    return {
      orderSequence,
      ...(context !== undefined ? { context } : {}),
      ...(pricing !== undefined ? { pricing } : {}),
      seqCached: false,
      allocatedNewSequence,
    };
  }

  /**
   * Submits a task order (with zero-RTT steady-state prep + automatic 1-RTT sequence-mismatch resync)
   * and immediately hedges pre-record `SubscribeOutput` across all accepted Builders in parallel.
   */
  streamTask(params: FastStreamTaskParams): FastTaskStream {
    let resolveTelemetry!: (t: FastTaskTelemetry) => void;
    let rejectTelemetry!: (e: unknown) => void;
    const telemetryPromise = new Promise<FastTaskTelemetry>((res, rej) => {
      resolveTelemetry = res;
      rejectTelemetry = rej;
    });
    // Prevent unhandled rejection if caller consumes only the async iterator and not `.telemetry`.
    telemetryPromise.catch(() => undefined);

    const generator = this.executeStreamTask(params, resolveTelemetry, rejectTelemetry);
    return {
      telemetry: telemetryPromise,
      [Symbol.asyncIterator]: () => generator,
    };
  }

  /**
   * Runs a complete task to verified `fin`, accumulating text (handling any provisional `'reset'`
   * cleanly) and returning both the final output and per-stage latency telemetry.
   */
  async runTask(params: FastStreamTaskParams): Promise<FastTaskResult> {
    let openResult: OpenTaskResult | undefined;
    const stream = this.streamTask({
      ...params,
      onOpenTask: (res) => {
        openResult = res;
        params.onOpenTask?.(res);
      },
    });

    let textChunks: string[] = [];
    let chunkCount = 0;
    let attested = false;
    let recorded = false;
    let finishReason: FinishReasonV1 | undefined;

    for await (const ev of stream) {
      if (ev.kind === 'reset') {
        textChunks = [];
        chunkCount = 0;
        recorded = false;
      } else if (ev.kind === 'chunk') {
        textChunks.push(ev.text);
        chunkCount++;
        if (ev.recorded === true) recorded = true;
      } else if (ev.kind === 'fin') {
        attested = ev.attested;
        finishReason = ev.finishReason;
        if (ev.recorded === true) recorded = true;
      }
    }

    const telemetry = await stream.telemetry;
    if (openResult === undefined) {
      throw new TrueOpenError('SDK_LOCAL', 'OUTPUT_STREAM_ABORTED', 'task stream ended without openTask result');
    }

    return {
      taskId: openResult.taskId,
      taskHash: openResult.taskHash,
      orderSequence: openResult.orderSequence,
      text: textChunks.join(''),
      chunkCount,
      attested,
      recorded,
      ...(finishReason !== undefined ? { finishReason } : {}),
      openResult,
      telemetry,
    };
  }

  /**
   * Allocates the next `orderSequence` and submits `openTask` under this session's FIFO async
   * sequence mutex, with zero-RTT cached chain context/height/pricing in steady state and automatic
   * 1-RTT sequence-mismatch / bound-Builder recovery. Concurrent calls on the same session are
   * serialized only through `openTask` acknowledgement (never blocking on on-chain admission).
   */
  async openOrder(params: FastOpenOrderParams): Promise<FastOpenOrderOutcome> {
    const aborted = (): TrueOpenError =>
      new TrueOpenError('SDK_LOCAL', 'OUTPUT_STREAM_ABORTED', `FastInferenceSession task stream aborted`);
    if (params.signal?.aborted === true) {
      throw aborted();
    }

    let prepMs = 0;
    let seqCached = false;
    let resyncedSequence = false;

    // Serialize `nextSequence` allocation, resync, cache invalidation, and `openTask` broadcast
    // under a FIFO async mutex so concurrent calls on the same `FastInferenceSession` never collide
    // on account/order sequence or clobber in-flight sequences during resync.
    const openResult = await this.withOrderSequenceLock(
      async () => {
        if (params.signal?.aborted === true) throw aborted();

        const submitClient = this.getOrderSubmitClient();
        const readStoreRecordSeq = async (idemKey: string): Promise<bigint | undefined> => {
          const store =
            (submitClient as unknown as { openTaskStore?: OpenTaskStore }).openTaskStore ??
            this.client.config?.openTaskStore;
          if (store === undefined) return undefined;
          let rec: Awaited<ReturnType<OpenTaskStore['get']>>;
          try {
            rec = await store.get(idemKey);
          } catch (cause) {
            // [R5-SDK-03] Never swallow store read errors as "no record" (which could trigger an
            // unverified resend); reset local sequence to cold and propagate `SDK_LOCAL_OPEN_TASK_STORE_FAILED`.
            this.invalidateCache();
            this.nextSequence = undefined;
            throw makeOpenTaskStoreReadError(idemKey, cause);
          }
          if (
            rec !== undefined &&
            typeof rec === 'object' &&
            rec !== null &&
            rec.sessionId === this.sessionId &&
            typeof rec.orderSequence === 'string' &&
            /^[0-9]+$/.test(rec.orderSequence)
          ) {
            return BigInt(rec.orderSequence);
          }
          return undefined;
        };

        let recordedIdempotencySeq: bigint | undefined;
        if (params.idempotencyKey !== undefined && params.orderSequence === undefined) {
          const maybeSeq = this.lookupRecordedIdempotencySequence(submitClient, params.idempotencyKey);
          recordedIdempotencySeq =
            maybeSeq !== undefined && typeof (maybeSeq as PromiseLike<bigint | undefined>).then === 'function'
              ? await maybeSeq
              : (maybeSeq as bigint | undefined);
        }

        const syncPrep = this.tryPrepareOrderSync(params, recordedIdempotencySeq);
        let prep: {
          readonly orderSequence: bigint;
          readonly context?: TaskOrderChainContext;
          readonly pricing?: ProfilePricing;
          readonly seqCached: boolean;
          readonly allocatedNewSequence: boolean;
        };
        if (syncPrep !== undefined) {
          prep = syncPrep;
          prepMs = 0;
          seqCached = true;
        } else {
          const tPrep0 = performance.now();
          prep = await this.prepareOrderColdOrResync(params, false, recordedIdempotencySeq);
          prepMs = Math.max(0, Math.round(performance.now() - tPrep0));
          seqCached = prep.seqCached;
        }

        const baseIdempotencyKey = params.idempotencyKey ?? generateIdempotencyKey();
        const buildOpenParams = (
          pState: { orderSequence: bigint; context?: TaskOrderChainContext; pricing?: ProfilePricing },
          idemKey: string,
        ): OpenTaskParams => ({
          sessionId: this.sessionId,
          orderSequence: pState.orderSequence,
          order: params.order,
          idempotencyKey: idemKey,
          ...(params.inputMediaType !== undefined ? { inputMediaType: params.inputMediaType } : {}),
          ...(params.orderWindow !== undefined ? { orderWindow: params.orderWindow } : {}),
          ...(pState.context !== undefined ? { context: pState.context } : {}),
          ...(pState.pricing !== undefined ? { pricing: pState.pricing } : {}),
          ...(params.ackTimeoutMs !== undefined ? { ackTimeoutMs: params.ackTimeoutMs } : {}),
          ...(params.signal !== undefined ? { signal: params.signal } : {}),
        });

          const rollbackIfTip = (seq: bigint, allocated: boolean): void => {
            if (allocated && this.nextSequence === seq + 1n) {
              this.nextSequence = seq;
            }
          };

          let result: OpenTaskResult;
          let usedOrderSequence = prep.orderSequence;
          let allocatedNewSeq = prep.allocatedNewSequence;
          try {
            if (recordedIdempotencySeq !== undefined) {
              // Ensure `retryRecordedOrder` always reads true on-chain `nextExpectedSequence`.
              this.cachedSession = undefined;
            }
            result = await submitClient.openTask(buildOpenParams(prep, baseIdempotencyKey));
          } catch (openErr) {
            if (Boolean(params.signal?.aborted)) {
              const persistedSeq = await readStoreRecordSeq(baseIdempotencyKey);
              if (params.idempotencyKey !== undefined && persistedSeq !== undefined) {
                this.rememberIdempotencySequence(params.idempotencyKey, persistedSeq);
              }
              if (persistedSeq !== undefined) {
                // Order bytes were already recorded for send before abort fired -> treat sequence as ambiguous.
                this.invalidateCache();
                this.nextSequence = undefined;
              } else {
                // Aborted before any order bytes were recorded/sent -> cleanly roll back tip sequence (`R4-SDK-03`).
                rollbackIfTip(usedOrderSequence, allocatedNewSeq);
              }
              throw aborted();
            }

            // [B/S-1, R2-SDK-01 & R4-SDK-01] Unconditionally invalidate local metadata caches on ANY
            // openTask failure (warm OR cold!) so `fastChain.querySession` inside `retryRecordedOrder`
            // never returns stale session metadata or SDK's optimistic `this.nextSequence` (`N+1`).
            const chainSeqBeforeInvalidate =
              recordedIdempotencySeq !== undefined ? this.cachedSession?.value.nextExpectedSequence : undefined;
            this.invalidateCache();

            const seqMismatch = params.orderSequence === undefined && isSequenceMismatchError(openErr);
            const staleBoundBuilder = isStaleBoundBuilderPreBroadcastRejection(openErr);

            if (seqMismatch && recordedIdempotencySeq === undefined) {
              // [R3-SDK-01 & R4-SDK-01] Never blindly allocate a fresh sequence on sequence-mismatch errors:
              // re-check `(baseIdempotencyKey, N)` against true chain state (`this.cachedSession === undefined`)
              // via `submitClient.openTask` (`retryRecordedOrder`).
              const persistedSeq = await readStoreRecordSeq(baseIdempotencyKey);
              if (persistedSeq !== undefined) {
                try {
                  result = await submitClient.openTask(
                    buildOpenParams(
                      {
                        orderSequence: persistedSeq,
                        ...(prep.context !== undefined ? { context: prep.context } : {}),
                        ...(prep.pricing !== undefined ? { pricing: prep.pricing } : {}),
                      },
                      baseIdempotencyKey,
                    ),
                  );
                } catch (verifyErr) {
                  const chainSeqObserved = this.cachedSession?.value.nextExpectedSequence;
                  this.invalidateCache();

                  const detailsRec =
                    verifyErr instanceof TrueOpenError &&
                    typeof verifyErr.details === 'object' &&
                    verifyErr.details !== null
                      ? (verifyErr.details as {
                          readonly taskHash?: unknown;
                          readonly provenHashConflict?: unknown;
                        })
                      : undefined;
                  // [R4-SDK-01 Bug 2 & R5-SDK-02] Only treat sequence N as provably occupied by a
                  // DIFFERENT order when `provenHashConflict` is explicitly `true` (different
                  // non-null `task_hash` NOT matching `previousTaskHashes` and NOT sharing the same
                  // `acceptedInputHash`!).
                  const provenOccupiedByOtherTaskHash =
                    verifyErr instanceof TrueOpenError &&
                    verifyErr.code === 'SDK_LOCAL_IDEMPOTENCY_SEQUENCE_CONSUMED' &&
                    (typeof detailsRec?.provenHashConflict === 'boolean'
                      ? detailsRec.provenHashConflict
                      : typeof detailsRec?.taskHash === 'string' && detailsRec.taskHash !== '');

                  if (!provenOccupiedByOtherTaskHash || params.idempotencyKey !== undefined) {
                    this.rememberIdempotencySequence(baseIdempotencyKey, persistedSeq);
                    attachRecordedIdempotencyKey(verifyErr, baseIdempotencyKey);
                    // [R4-SDK-02, R4-SDK-03 & R5-SDK-01] Never pre-allocate/discard a sequence via warmup!
                    // Roll back tip to `persistedSeq` ONLY when true chain `nextExpectedSequence === persistedSeq`;
                    // whenever `chainSeqObserved < persistedSeq` (an off-chain gap exists below `persistedSeq`)
                    // or `chainSeqObserved > persistedSeq`, clear `this.nextSequence = undefined` to heal on cold read.
                    if (chainSeqObserved !== undefined && chainSeqObserved === persistedSeq) {
                      rollbackIfTip(usedOrderSequence, allocatedNewSeq);
                    } else {
                      this.nextSequence = undefined;
                    }
                    throw verifyErr;
                  }

                  // Sequence N is provably occupied on chain by a DIFFERENT non-null `task_hash` (with
                  // a different input hash) and the caller did not pin `idempotencyKey`: resync to fresh
                  // `nextExpectedSequence` and send once under a fresh generated key.
                  this.nextSequence = undefined;
                  resyncedSequence = true;
                  const tResync0 = performance.now();
                  const resynced = await this.prepareOrderColdOrResync(params, true);
                  prepMs += Math.max(0, Math.round(performance.now() - tResync0));
                  usedOrderSequence = resynced.orderSequence;
                  allocatedNewSeq = resynced.allocatedNewSequence;
                  const retryIdemKey = generateIdempotencyKey();
                  try {
                    result = await submitClient.openTask(buildOpenParams(resynced, retryIdemKey));
                  } catch (retryErr) {
                    this.invalidateCache();
                    const retryPersisted = await readStoreRecordSeq(retryIdemKey);
                    if (retryPersisted !== undefined) {
                      this.rememberIdempotencySequence(retryIdemKey, retryPersisted);
                      attachRecordedIdempotencyKey(retryErr, retryIdemKey);
                    }
                    if (
                      isAmbiguousOpenTaskFailure(retryErr) ||
                      isSequenceMismatchError(retryErr) ||
                      isSequenceGapRejectionError(retryErr)
                    ) {
                      this.nextSequence = undefined;
                    } else {
                      rollbackIfTip(usedOrderSequence, allocatedNewSeq);
                    }
                    throw retryErr;
                  }
                }
              } else {
                // `openTaskStore` has no record for `baseIdempotencyKey` (pre-sign error or custom client stub):
                // resync cold from chain so `this.nextSequence` heals to the fresh chain sequence, and only
                // auto-retry when the caller did NOT pin an explicit `idempotencyKey`.
                rollbackIfTip(usedOrderSequence, allocatedNewSeq);
                resyncedSequence = true;
                const tResync0 = performance.now();
                const resynced = await this.prepareOrderColdOrResync(params, true);
                prepMs += Math.max(0, Math.round(performance.now() - tResync0));
                if (params.idempotencyKey !== undefined) {
                  rollbackIfTip(resynced.orderSequence, resynced.allocatedNewSequence);
                  this.rememberIdempotencySequence(params.idempotencyKey, usedOrderSequence);
                  throw openErr;
                }
                if (resynced.orderSequence === usedOrderSequence) {
                  rollbackIfTip(resynced.orderSequence, resynced.allocatedNewSequence);
                  this.invalidateCache();
                  throw openErr;
                }
                usedOrderSequence = resynced.orderSequence;
                allocatedNewSeq = resynced.allocatedNewSequence;
                const retryIdemKey = generateIdempotencyKey();
                try {
                  result = await submitClient.openTask(buildOpenParams(resynced, retryIdemKey));
                } catch (retryErr) {
                  this.invalidateCache();
                  const retryPersisted = await readStoreRecordSeq(retryIdemKey);
                  if (retryPersisted !== undefined) {
                    this.rememberIdempotencySequence(retryIdemKey, retryPersisted);
                    attachRecordedIdempotencyKey(retryErr, retryIdemKey);
                  }
                  if (
                    isAmbiguousOpenTaskFailure(retryErr) ||
                    isSequenceMismatchError(retryErr) ||
                    isSequenceGapRejectionError(retryErr)
                  ) {
                    this.nextSequence = undefined;
                  } else {
                    rollbackIfTip(usedOrderSequence, allocatedNewSeq);
                  }
                  throw retryErr;
                }
              }
            } else if (staleBoundBuilder) {
              // [R2-SDK-01, R2-SDK-03, R3-SDK-03 & R4-SDK-03] `NEXUS_INGRESS_SESSION_BOUND_ELSEWHERE`:
              // verify on-chain `nextExpectedSequence` is STILL `=== N` (`usedOrderSequence`) without
              // allocating a spare sequence (`forceResync = false` after `invalidateCache()`), then
              // re-send on the newly bound Builder under the exact same `(baseIdempotencyKey, N)`.
              rollbackIfTip(usedOrderSequence, allocatedNewSeq);
              const tRefresh0 = performance.now();
              const refreshed = await this.prepareOrderColdOrResync(params, false, usedOrderSequence);
              prepMs += Math.max(0, Math.round(performance.now() - tRefresh0));
              const chainSeqNow = this.cachedSession?.value.nextExpectedSequence;

              if (chainSeqNow !== undefined && chainSeqNow > usedOrderSequence) {
                this.nextSequence = chainSeqNow;
                if (params.idempotencyKey !== undefined) {
                  this.rememberIdempotencySequence(params.idempotencyKey, usedOrderSequence);
                }
                const persistedSeq = await readStoreRecordSeq(baseIdempotencyKey);
                if (persistedSeq === usedOrderSequence) {
                  result = await submitClient.openTask(
                    buildOpenParams(
                      {
                        orderSequence: usedOrderSequence,
                        ...(refreshed.context !== undefined ? { context: refreshed.context } : {}),
                        ...(refreshed.pricing !== undefined ? { pricing: refreshed.pricing } : {}),
                      },
                      baseIdempotencyKey,
                    ),
                  );
                } else {
                  throw openErr;
                }
              } else {
                try {
                  result = await submitClient.openTask(
                    buildOpenParams(
                      {
                        orderSequence: usedOrderSequence,
                        ...(refreshed.context !== undefined ? { context: refreshed.context } : {}),
                        ...(refreshed.pricing !== undefined ? { pricing: refreshed.pricing } : {}),
                      },
                      baseIdempotencyKey,
                    ),
                  );
                  if (
                    params.orderSequence === undefined &&
                    (this.nextSequence === undefined || this.nextSequence <= usedOrderSequence)
                  ) {
                    this.nextSequence = usedOrderSequence + 1n;
                  }
                } catch (retryErr) {
                  const retryPersisted = await readStoreRecordSeq(baseIdempotencyKey);
                  if (retryPersisted !== undefined) {
                    this.rememberIdempotencySequence(baseIdempotencyKey, retryPersisted);
                    attachRecordedIdempotencyKey(retryErr, baseIdempotencyKey);
                  } else if (params.idempotencyKey !== undefined) {
                    this.rememberIdempotencySequence(params.idempotencyKey, usedOrderSequence);
                  }
                  this.invalidateCache();
                  if (
                    isAmbiguousOpenTaskFailure(retryErr) ||
                    isSequenceMismatchError(retryErr) ||
                    isSequenceGapRejectionError(retryErr)
                  ) {
                    this.nextSequence = undefined;
                  }
                  throw retryErr;
                }
              }
            } else {
              // [R2-SDK-01, B/S-8, R3-SDK-02, R4-SDK-03 & R5-SDK-01] Never auto-resubmit with a new
              // sequence (`N+1`)! Clear `this.nextSequence = undefined` on ambiguous transport/timeout
              // errors AND on sequence-gap/suspended rejections (`NEXUS_INGRESS_ORDER_SEQUENCE_CONFLICT`,
              // `NEXUS_INGRESS_SESSION_SUSPENDED`) so the next call heals from `chain.querySession()`;
              // on other explicit deterministic rejections, `rollbackIfTip` preserves in-flight sequences.
              const ambiguous = isAmbiguousOpenTaskFailure(openErr);
              const seqGap = isSequenceGapRejectionError(openErr);
              const persistedSeq = await readStoreRecordSeq(baseIdempotencyKey);
              if (persistedSeq !== undefined) {
                this.rememberIdempotencySequence(baseIdempotencyKey, persistedSeq);
                attachRecordedIdempotencyKey(openErr, baseIdempotencyKey);
              } else if (params.idempotencyKey !== undefined && ambiguous) {
                this.rememberIdempotencySequence(params.idempotencyKey, usedOrderSequence);
              }
              if (ambiguous || seqGap || (isSequenceMismatchError(openErr) && params.orderSequence !== undefined)) {
                this.nextSequence = undefined;
              } else {
                rollbackIfTip(usedOrderSequence, allocatedNewSeq);
                if (
                  chainSeqBeforeInvalidate !== undefined &&
                  (this.nextSequence === undefined || chainSeqBeforeInvalidate > this.nextSequence)
                ) {
                  this.nextSequence = chainSeqBeforeInvalidate;
                }
              }
              throw openErr;
            }
          }

          if (params.idempotencyKey !== undefined) {
            this.rememberIdempotencySequence(params.idempotencyKey, result.orderSequence);
          }

          if (
            params.orderSequence === undefined &&
            (this.nextSequence === undefined || this.nextSequence <= result.orderSequence)
          ) {
            this.nextSequence = result.orderSequence + 1n;
          }

          // Only advance `cachedHeight.atMs` when `openTask` performed a real chain read returning a
          // strictly higher height (never reset `atMs = Date.now()` when `openRes.context` merely echoes
          // cached or caller-supplied height, preventing high-frequency height-cache freeze!).
          if (result.context !== undefined && params.context === undefined) {
            this.cachedContext = result.context;
            if (this.cachedHeight === undefined || result.context.latestHeight > this.cachedHeight.height) {
              this.cachedHeight = { height: result.context.latestHeight, atMs: Date.now() };
            }
          }

          return result;
        },
        {
          ...(params.signal !== undefined ? { signal: params.signal } : {}),
          timeoutMs: this.orderSequenceLockTimeoutMs,
        },
      );

    return { openResult, prepMs, seqCached, resyncedSequence };
  }

  private async *executeStreamTask(
    params: FastStreamTaskParams,
    resolveTelemetry: (t: FastTaskTelemetry) => void,
    rejectTelemetry: (e: unknown) => void,
  ): AsyncGenerator<OutputStreamEvent, void, undefined> {
    const aborted = (): TrueOpenError =>
      new TrueOpenError('SDK_LOCAL', 'OUTPUT_STREAM_ABORTED', `FastInferenceSession task stream aborted`);
    if (params.signal?.aborted === true) {
      const err = aborted();
      rejectTelemetry(err);
      throw err;
    }

    const tStart = performance.now();

    try {
      const { openResult: openRes, prepMs, seqCached, resyncedSequence } = await this.openOrder(params);

      const ackMs = Math.max(0, Math.round(performance.now() - tStart));
      params.onOpenTask?.(openRes);

      // 2. Multi-Builder Hedged Pre-Record Streaming across ALL accepted Builders in `openRes.builders`.
      const acceptedBuilders = openRes.builders.filter(
        (b) => (b.ack === undefined || b.ack.accepted === true) && b.error === undefined,
      );

      let firstChunkMs: number | undefined;
      let ttftFromAckMs: number | undefined;
      let recordedMs: number | undefined;
      let winningBuilder = acceptedBuilders[0]?.address ?? openRes.boundBuilder ?? '';

      const observeEventTiming = (ev: OutputStreamEvent): void => {
        const elapsed = Math.max(0, Math.round(performance.now() - tStart));
        if ((ev.kind === 'chunk' || ev.kind === 'fin') && firstChunkMs === undefined) {
          firstChunkMs = elapsed;
          ttftFromAckMs = Math.max(0, elapsed - ackMs);
        }
        if ((ev.kind === 'chunk' || ev.kind === 'fin') && ev.recorded === true && recordedMs === undefined) {
          recordedMs = elapsed;
        }
        if (this.cachedHeight === undefined || Date.now() - this.cachedHeight.atMs > this.heightTtlMs) {
          this.triggerBackgroundRefresh();
        }
      };

      const beforeRecordOpt =
        params.allowUnrecordedFin === true ? { ...openRes, allowUnrecordedFin: true } : openRes;

      // Fallback when openRes has 0 builders (e.g. idempotent RECORDED replay).
      if (acceptedBuilders.length === 0) {
        const streamOpts: StreamOutputParams = {
          sessionId: this.sessionId,
          taskId: openRes.taskId,
          ...(openRes.status !== OpenTaskStatusV1.RECORDED && openRes.builders.length > 0
            ? { beforeRecord: beforeRecordOpt }
            : {}),
          ...(params.admissionWait !== undefined ? { admissionWait: params.admissionWait } : {}),
          ...(params.idleTimeoutMs !== undefined ? { idleTimeoutMs: params.idleTimeoutMs } : {}),
          ...(params.finSignaturePolicy !== undefined ? { finSignaturePolicy: params.finSignaturePolicy } : {}),
          ...(params.ack !== undefined ? { ack: params.ack } : {}),
          ...(params.onCheckpoint !== undefined ? { onCheckpoint: params.onCheckpoint } : {}),
          ...(params.signal !== undefined ? { signal: params.signal } : {}),
        };
        for await (const ev of this.client.streamOutput(streamOpts)) {
          observeEventTiming(ev);
          yield ev;
        }
        const finMs = Math.max(0, Math.round(performance.now() - tStart));
        const telemetry: FastTaskTelemetry = {
          taskId: openRes.taskId,
          orderSequence: openRes.orderSequence,
          seqCached,
          resyncedSequence,
          buildersFannedOut: 1,
          winningBuilder,
          prepMs,
          ackMs,
          firstChunkMs: firstChunkMs ?? finMs,
          ttftFromAckMs: ttftFromAckMs ?? Math.max(0, finMs - ackMs),
          ...(recordedMs !== undefined ? { recordedMs } : {}),
          finMs,
        };
        this._lastTelemetry = telemetry;
        params.onTelemetry?.(telemetry);
        resolveTelemetry(telemetry);
        return;
      }

      interface HedgedCandidate {
        readonly builder: OpenTaskBuilderResult;
        readonly client: FastBuilderStreamClient;
        readonly abort: AbortController;
        readonly iterator: AsyncIterator<OutputStreamEvent>;
        readonly firstStep: Promise<IteratorResult<OutputStreamEvent>>;
        checkpoint?: OutputStreamVerifierCheckpoint;
      }

      const lifeAbort = new AbortController();
      const onCallerAbort = (): void => lifeAbort.abort();
      params.signal?.addEventListener('abort', onCallerAbort, { once: true });
      const callerAbortedP = new Promise<'caller_abort'>((resolve) => {
        if (lifeAbort.signal.aborted) resolve('caller_abort');
        else lifeAbort.signal.addEventListener('abort', () => resolve('caller_abort'), { once: true });
      });

      const candidates: HedgedCandidate[] = [];
      let winner: HedgedCandidate | undefined;
      let firstWinnerEvent: OutputStreamEvent | undefined;

      const teardownCandidate = (c: HedgedCandidate): void => {
        c.abort.abort();
        void c.iterator.return?.().catch(() => undefined);
      };

      try {
        for (const builder of acceptedBuilders) {
          const bc = this.getOrCreateBuilderClient(builder);
          const perBuilderAbort = new AbortController();
          lifeAbort.signal.addEventListener('abort', () => perBuilderAbort.abort(), { once: true });

          const candidateRef: { current?: HedgedCandidate } = {};
          const iterable = bc.streamOutput({
            sessionId: this.sessionId,
            taskId: openRes.taskId,
            builderAddress: builder.address,
            beforeRecord: beforeRecordOpt,
            ...(params.admissionWait !== undefined ? { admissionWait: params.admissionWait } : {}),
            ...(params.idleTimeoutMs !== undefined ? { idleTimeoutMs: params.idleTimeoutMs } : {}),
            ...(params.finSignaturePolicy !== undefined ? { finSignaturePolicy: params.finSignaturePolicy } : {}),
            ...(params.ack !== undefined ? { ack: params.ack } : {}),
            onCheckpoint: async (cp) => {
              if (candidateRef.current !== undefined) {
                candidateRef.current.checkpoint = cp;
              }
              if (winner === undefined || winner === candidateRef.current) {
                await params.onCheckpoint?.(cp);
              }
            },
            signal: perBuilderAbort.signal,
          });
          const iterator = iterable[Symbol.asyncIterator]();
          const firstStep = iterator.next();
          firstStep.catch(() => undefined);

          const cand: HedgedCandidate = {
            builder,
            client: bc,
            abort: perBuilderAbort,
            iterator,
            firstStep,
          };
          candidateRef.current = cand;
          candidates.push(cand);
        }

        const active = [...candidates];
        const raceErrors: unknown[] = [];

        while (active.length > 0 && winner === undefined) {
          type RaceOutcome =
            | { readonly kind: 'step'; readonly candidate: HedgedCandidate; readonly step: IteratorResult<OutputStreamEvent> }
            | { readonly kind: 'error'; readonly candidate: HedgedCandidate; readonly error: unknown }
            | 'caller_abort';

          const outcome = await Promise.race<RaceOutcome>([
            callerAbortedP,
            ...active.map((c) =>
              c.firstStep.then(
                (step): RaceOutcome => ({ kind: 'step', candidate: c, step }),
                (error: unknown): RaceOutcome => ({ kind: 'error', candidate: c, error }),
              ),
            ),
          ]);

          if (outcome === 'caller_abort') {
            throw aborted();
          }

          if (outcome.kind === 'error') {
            const idx = active.indexOf(outcome.candidate);
            if (idx >= 0) active.splice(idx, 1);
            teardownCandidate(outcome.candidate);
            raceErrors.push(outcome.error);
            continue;
          }

          if (outcome.step.done === true) {
            const idx = active.indexOf(outcome.candidate);
            if (idx >= 0) active.splice(idx, 1);
            teardownCandidate(outcome.candidate);
            continue;
          }

          // Winning Builder delivered the first verified output event!
          winner = outcome.candidate;
          firstWinnerEvent = outcome.step.value;
          winningBuilder = winner.builder.address;

          // Immediately abort ALL losing Builders' idle SubscribeOutput streams!
          for (const other of candidates) {
            if (other !== winner) {
              teardownCandidate(other);
            }
          }
        }

        if (winner === undefined || firstWinnerEvent === undefined) {
          // All hedged SubscribeOutput streams failed before any event: attempt terminal fetch recovery if configured.
          const recovered = await this.tryFetchTerminalOutputFallback(
            openRes,
            acceptedBuilders,
            params.finSignaturePolicy,
          );
          if (recovered !== undefined) {
            for (const ev of recovered) {
              observeEventTiming(ev);
              yield ev;
            }
          } else {
            throw (
              raceErrors[0] ??
              new TrueOpenError(
                'DATA',
                'DATA_OUTPUT_STREAM_RETRIES_EXHAUSTED',
                `all ${acceptedBuilders.length} Builder output streams ended without events for task ${openRes.taskId}`,
                { retriable: true },
              )
            );
          }
        } else {
          let sawFin = false;
          let yieldedChunks = 0;
          let winnerRecorded = false;

          const handleWinnerEvent = (ev: OutputStreamEvent): void => {
            observeEventTiming(ev);
            if (ev.kind === 'chunk') {
              yieldedChunks++;
              if (ev.recorded === true) winnerRecorded = true;
            } else if (ev.kind === 'reset') {
              yieldedChunks = 0;
              winnerRecorded = false;
            } else if (ev.kind === 'fin') {
              sawFin = true;
              if (ev.recorded === true) winnerRecorded = true;
            }
          };

          handleWinnerEvent(firstWinnerEvent);
          yield firstWinnerEvent;

          if (!sawFin) {
            try {
              for (;;) {
                const step = await winner.iterator.next();
                if (step.done === true) break;
                handleWinnerEvent(step.value);
                yield step.value;
                if (sawFin) break;
              }
            } catch (midStreamErr) {
              if (lifeAbort.signal.aborted) throw aborted();
              teardownCandidate(winner);

              // Stream mid-stream failover events incrementally without unbounded buffering.
              for await (const ev of this.failoverAfterMidStreamDrop({
                openRes,
                failedBuilder: winner.builder.address,
                acceptedBuilders,
                lastCheckpoint: winner.checkpoint,
                yieldedChunks,
                winnerRecorded,
                params,
                signal: lifeAbort.signal,
              })) {
                handleWinnerEvent(ev);
                yield ev;
              }
              if (!sawFin) {
                throw midStreamErr;
              }
            }
          }

          teardownCandidate(winner);
        }

        const finMs = Math.max(0, Math.round(performance.now() - tStart));
        const telemetry: FastTaskTelemetry = {
          taskId: openRes.taskId,
          orderSequence: openRes.orderSequence,
          seqCached,
          resyncedSequence,
          buildersFannedOut: acceptedBuilders.length,
          winningBuilder,
          prepMs,
          ackMs,
          firstChunkMs: firstChunkMs ?? finMs,
          ttftFromAckMs: ttftFromAckMs ?? Math.max(0, finMs - ackMs),
          ...(recordedMs !== undefined ? { recordedMs } : {}),
          finMs,
        };
        this._lastTelemetry = telemetry;
        params.onTelemetry?.(telemetry);
        resolveTelemetry(telemetry);
      } finally {
        params.signal?.removeEventListener('abort', onCallerAbort);
        lifeAbort.abort();
        for (const c of candidates) {
          teardownCandidate(c);
        }
      }
    } catch (err) {
      rejectTelemetry(err);
      throw err;
    }
  }

  private async *failoverAfterMidStreamDrop(ctx: {
    readonly openRes: OpenTaskResult;
    readonly failedBuilder: string;
    readonly acceptedBuilders: readonly OpenTaskBuilderResult[];
    readonly lastCheckpoint: OutputStreamVerifierCheckpoint | undefined;
    readonly yieldedChunks: number;
    readonly winnerRecorded: boolean;
    readonly params: FastStreamTaskParams;
    readonly signal: AbortSignal;
  }): AsyncGenerator<OutputStreamEvent, void, undefined> {
    const { openRes, failedBuilder, acceptedBuilders, params, signal } = ctx;
    const remaining = acceptedBuilders.filter((b) => b.address !== failedBuilder);
    let activeCheckpoint = ctx.lastCheckpoint;
    let activeYieldedChunks = ctx.yieldedChunks;
    let activeRecorded = ctx.winnerRecorded;

    for (const candidateBuilder of remaining) {
      if (signal.aborted) break;
      const canResumeCheckpoint = activeRecorded && activeCheckpoint !== undefined && activeYieldedChunks > 0;
      const bc = this.getOrCreateBuilderClient(candidateBuilder);
      const ac = new AbortController();
      const onAbort = (): void => ac.abort();
      signal.addEventListener('abort', onAbort, { once: true });
      let sawFin = false;
      try {
        let emittedProvisionalReset = false;
        const stream = bc.streamOutput({
          sessionId: this.sessionId,
          taskId: openRes.taskId,
          builderAddress: candidateBuilder.address,
          ...(canResumeCheckpoint ? { checkpoint: activeCheckpoint! } : { beforeRecord: openRes }),
          ...(params.admissionWait !== undefined ? { admissionWait: params.admissionWait } : {}),
          ...(params.idleTimeoutMs !== undefined ? { idleTimeoutMs: params.idleTimeoutMs } : {}),
          ...(params.finSignaturePolicy !== undefined ? { finSignaturePolicy: params.finSignaturePolicy } : {}),
          ...(params.ack !== undefined ? { ack: params.ack } : {}),
          onCheckpoint: async (cp) => {
            activeCheckpoint = cp;
            await params.onCheckpoint?.(cp);
          },
          signal: ac.signal,
        });
        for await (const ev of stream) {
          if (!canResumeCheckpoint && activeYieldedChunks > 0 && !emittedProvisionalReset) {
            emittedProvisionalReset = true;
            activeYieldedChunks = 0;
            activeRecorded = false;
            yield {
              kind: 'reset',
              previousDispatchTicketHash:
                activeCheckpoint?.dispatchTicketHash !== undefined
                  ? hash32Text(activeCheckpoint.dispatchTicketHash)
                  : '',
              dispatchTicketHash: '',
            };
          }
          if (ev.kind === 'chunk') {
            activeYieldedChunks++;
            if (ev.recorded === true) activeRecorded = true;
          } else if (ev.kind === 'reset') {
            activeYieldedChunks = 0;
            activeRecorded = false;
          } else if (ev.kind === 'fin') {
            sawFin = true;
            if (ev.recorded === true) activeRecorded = true;
          }
          yield ev;
        }
        if (sawFin) {
          return;
        }
      } catch {
        // Try next remaining Builder or terminal fetchTaskOutput.
      } finally {
        signal.removeEventListener('abort', onAbort);
        ac.abort();
      }
    }

    const terminal = await this.tryFetchTerminalOutputFallback(
      openRes,
      acceptedBuilders,
      params.finSignaturePolicy,
    );
    if (terminal !== undefined) {
      if (activeYieldedChunks > 0) {
        yield {
          kind: 'reset',
          previousDispatchTicketHash:
            activeCheckpoint?.dispatchTicketHash !== undefined ? hash32Text(activeCheckpoint.dispatchTicketHash) : '',
          dispatchTicketHash: '',
        };
      }
      for (const ev of terminal) {
        yield ev;
      }
    }
  }

  private async tryFetchTerminalOutputFallback(
    openRes: OpenTaskResult,
    acceptedBuilders: readonly OpenTaskBuilderResult[],
    finSignaturePolicy?: StreamOutputParams['finSignaturePolicy'],
  ): Promise<OutputStreamEvent[] | undefined> {
    if (this.client.config?.taskReader === undefined) return undefined;

    for (const b of acceptedBuilders) {
      const bc = this.getOrCreateBuilderClient(b);
      const fetcher = bc.fetchTaskOutput?.bind(bc) ?? this.client.fetchTaskOutput?.bind(this.client);
      if (fetcher === undefined) continue;
      try {
        const got = await fetcher({
          sessionId: this.sessionId,
          taskId: openRes.taskId,
          builderAddress: b.address,
        });
        // If caller explicitly required a signed Worker Fin and neither a verified Fin nor an
        // on-chain InferReceipt is present, refuse unattested output and try the next Builder.
        if (
          got.finishReason === undefined &&
          finSignaturePolicy === 'require' &&
          got.receipt === undefined
        ) {
          continue;
        }
        const events: OutputStreamEvent[] = [];
        const acc = new MmrAccumulator(OUTPUT_MMR_DOMAIN);
        const decoder = new TextDecoder('utf-8', { ignoreBOM: true });
        for (let i = 0; i < got.chunks.length; i++) {
          const chunkBytes = got.chunks[i]!;
          const root = acc.append(chunkBytes);
          const text = decoder.decode(chunkBytes, { stream: i < got.chunks.length - 1 });
          events.push({
            kind: 'chunk',
            seq: BigInt(i),
            text,
            mmrRoot: Uint8Array.from(root),
            recorded: true,
          });
        }
        if (got.finishReason !== undefined) {
          events.push({
            kind: 'fin',
            attested: true,
            finishReason: got.finishReason,
            recorded: true,
          });
        } else {
          // Never fabricate FinishReasonV1.EOS_TOKEN ('stop') when no Worker-signed Fin verified:
          // output truncation vs EOS cannot be inferred from the committed bytes alone.
          events.push({
            kind: 'fin',
            attested: false,
            finishReason: undefined,
            recorded: true,
          });
        }
        return events;
      } catch {
        // Try next Builder.
      }
    }
    return undefined;
  }
}
