import { TrueOpenClient, nextRetryIdempotencyKey } from './client';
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

export interface FastStreamTaskParams {
  readonly order: TaskOrderIntent;
  /** Optional explicit idempotency key; auto-generated via CSPRNG if omitted. */
  readonly idempotencyKey?: string;
  /** Optional explicit sequence override (for manual RBF); defaults to optimistic cached sequence. */
  readonly orderSequence?: bigint;
  readonly context?: TaskOrderChainContext;
  readonly pricing?: ProfilePricing;
  readonly ackTimeoutMs?: number;
  readonly idleTimeoutMs?: number;
  readonly admissionWait?: StreamOutputParams['admissionWait'];
  readonly finSignaturePolicy?: StreamOutputParams['finSignaturePolicy'];
  readonly ack?: boolean;
  readonly onCheckpoint?: (checkpoint: OutputStreamVerifierCheckpoint) => void | Promise<void>;
  readonly onOpenTask?: (openResult: OpenTaskResult) => void;
  readonly onTelemetry?: (telemetry: FastTaskTelemetry) => void;
  readonly signal?: AbortSignal;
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
  /** Max age (`ms`) allowed for stale-while-revalidate zero-RTT order prep (default `1500`). */
  readonly maxStaleHeightMs?: number;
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
    for (let i = 0; i < 8; i++) {
      const sigObj = secp256k1.sign(msg, priv, { lowS: true, prehash: false });
      sigObj.recoverPublicKey(msg);
      secp256k1.verify(sigObj.toCompactRawBytes(), msg, pub, { lowS: true, prehash: false, format: 'compact' });
      ecvrfEncodeToCurve(msg, priv);
    }
  } catch {
    // Best-effort JIT warmup only.
  }
}

function generateIdempotencyKey(): string {
  return `fast-${toHex(randomBytes(16))}`;
}

function isSequenceMismatchError(err: unknown): boolean {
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

/**
 * First-class ultra-low-latency inference session wrapper around `TrueOpenClient`:
 *
 * 1. **`warmup()`**: pre-resolves all Session `BuilderSet` endpoints (`serviceEndpoint` + `tlsPubkeyHash`),
 *    instantiates & caches per-Builder `TrueOpenClient` instances (sharing warm HTTP/2 transports,
 *    session keys, and `drawCache`), pre-fetches `(latestHeight, nextOrderSequence)` in parallel,
 *    and pre-warms `drawCache` + Builder service keys so `verifyDispatchResultHeader` takes `<2ms`
 *    with **0 chain RPCs on the TTFT critical path**.
 * 2. **Zero-RTT Steady-State Order Prep**: caches `latestHeight` & `TaskOrderChainContext` with
 *    non-blocking stale-while-revalidate refresh (`heightTtlMs = 350ms`, `maxStaleHeightMs = 1500ms`)
 *    plus optimistic local `orderSequence++` with automatic sequence-mismatch detection & 1-RTT
 *    parallel resync (`prepMs === 0` in steady state).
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
  private readonly customBuilderClientFactory:
    | ((builder: OpenTaskBuilderResult) => FastBuilderStreamClient)
    | undefined;

  private readonly builderClients = new Map<string, FastBuilderStreamClient>();
  private readonly cachedPricing = new Map<string, ProfilePricing>();
  private readonly cachedDescriptors = new Map<string, ServiceDescriptorRef>();
  private resolvedBuilderEndpoints: TaskBuilderEndpoint[] = [];

  private nextSequence: bigint | undefined;
  private cachedSession: StreamStateView | undefined;
  private cachedHeight: { readonly height: bigint; readonly atMs: number } | undefined;
  private cachedContext: TaskOrderChainContext | undefined;
  private cachedBuilderSet: BuilderSetSnapshot | undefined;
  private cachedFeeDenom: string | undefined;

  private backgroundRefreshP: Promise<void> | undefined;
  private warmupP: Promise<FastWarmupResult> | undefined;
  private fastOrderClient: TrueOpenClient | undefined;
  private _lastTelemetry: FastTaskTelemetry | undefined;

  constructor(config: FastInferenceSessionConfig) {
    strictHash32('session_id', config.sessionId);
    const heightTtlMs = config.heightTtlMs ?? DEFAULT_FAST_HEIGHT_TTL_MS;
    const maxStaleHeightMs = config.maxStaleHeightMs ?? DEFAULT_FAST_MAX_STALE_HEIGHT_MS;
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

    this.client = config.client;
    this.sessionId = config.sessionId;
    this.defaultModel = config.defaultModel;
    this.heightTtlMs = heightTtlMs;
    this.maxStaleHeightMs = maxStaleHeightMs;
    this.customBuilderClientFactory = config.builderClientFactory;

    if (config.initialOrderSequence !== undefined) {
      this.nextSequence = config.initialOrderSequence;
    }
    if (config.initialSessionState !== undefined) {
      this.cachedSession = config.initialSessionState;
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

  private async executeWarmup(): Promise<FastWarmupResult> {
    const t0 = performance.now();
    warmCryptoJitOnce();
    const cfg = this.client.config;
    const hub = cfg?.hub;
    const chain = cfg?.chain;

    const sessionPromise: Promise<StreamStateView | undefined> =
      this.cachedSession !== undefined
        ? Promise.resolve(this.cachedSession)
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
      this.cachedSession = session;
      if (this.nextSequence === undefined) {
        this.nextSequence = session.nextExpectedSequence;
      }
    }
    if (feeDenom !== undefined) {
      this.cachedFeeDenom = feeDenom;
    }
    if (model !== undefined && pricing !== undefined) {
      this.cachedPricing.set(`${model.modelId}:${model.profileVersion}`, pricing);
    }

    const latestHeight = resolved?.context.latestHeight ?? rawHeight ?? 0n;
    if (latestHeight > 0n) {
      this.cachedHeight = { height: latestHeight, atMs: nowMs };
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
            this.cachedDescriptors.set(address, ref);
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

    const fastChain: ChainClient = {
      ...rawChain,
      querySession: async (sid: string): Promise<StreamStateView> => {
        if (sid === this.sessionId && this.cachedSession !== undefined) {
          return {
            ...this.cachedSession,
            nextExpectedSequence: this.nextSequence ?? this.cachedSession.nextExpectedSequence,
          };
        }
        const fresh = await rawChain.querySession(sid);
        if (sid === this.sessionId) this.cachedSession = fresh;
        return fresh;
      },
    };

    const fastHub: FacadeHubReader | undefined =
      rawHub === undefined
        ? undefined
        : {
            ...rawHub,
            getLatestHeight: async (): Promise<bigint> => {
              const nowMs = Date.now();
              if (this.cachedHeight !== undefined && nowMs - this.cachedHeight.atMs <= this.maxStaleHeightMs) {
                if (nowMs - this.cachedHeight.atMs > this.heightTtlMs) {
                  this.triggerBackgroundRefresh();
                }
                return this.cachedHeight.height;
              }
              const h = await rawHub.getLatestHeight();
              this.cachedHeight = { height: h, atMs: Date.now() };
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
            ...(rawHub.getBusinessDenom !== undefined
              ? {
                  getBusinessDenom: async (): Promise<string> => {
                    if (this.cachedFeeDenom !== undefined) return this.cachedFeeDenom;
                    const d = await rawHub.getBusinessDenom!();
                    this.cachedFeeDenom = d;
                    return d;
                  },
                }
              : {}),
            getServiceDescriptor: async (addr: string, pt?: string): Promise<ServiceDescriptorRef> => {
              if (pt === undefined || pt === 'PARTICIPANT_TYPE_BUILDER') {
                const cachedDesc = this.cachedDescriptors.get(addr);
                if (cachedDesc !== undefined) return cachedDesc;
              }
              const freshDesc = await rawHub.getServiceDescriptor(addr, pt);
              if (pt === undefined || pt === 'PARTICIPANT_TYPE_BUILDER') {
                this.cachedDescriptors.set(addr, freshDesc);
              }
              return freshDesc;
            },
          };

    // Clone via forBuilder first to inherit shared drawCache/registeredKeys/sessionGrants, then rebind config.
    const sibling = this.client.forBuilder('', '');
    const internals = {
      readCache: (sibling as unknown as { readCache: unknown }).readCache,
      drawCache: (sibling as unknown as { drawCache: unknown }).drawCache,
      registeredKeys: (sibling as unknown as { registeredKeys: unknown }).registeredKeys,
      sessionGrants: sibling.sessionGrants,
      openTaskStore: (sibling as unknown as { openTaskStore: unknown }).openTaskStore,
      prewarmedServiceKeys: (sibling as unknown as { prewarmedServiceKeys: unknown }).prewarmedServiceKeys,
    };
    this.fastOrderClient = new TrueOpenClient(
      {
        ...baseCfg,
        chain: fastChain,
        ...(fastHub !== undefined ? { hub: fastHub } : {}),
        chainReadCache: baseCfg.chainReadCache ?? true,
        // Keep base client's transport when endpoint is empty.
        ingressTransport: baseCfg.ingressTransport,
      },
      internals as never,
    );
    return this.fastOrderClient;
  }

  private triggerBackgroundRefresh(): void {
    if (this.backgroundRefreshP !== undefined) return;
    const hub = this.client.config?.hub;
    if (hub === undefined) return;

    const p = resolveTaskOrderContextWithBuilderSet(hub, this.client.config.chainId)
      .then((resolved) => {
        this.cachedHeight = { height: resolved.context.latestHeight, atMs: Date.now() };
        this.cachedContext = resolved.context;
        this.cachedBuilderSet = resolved.builderSet;
      })
      .catch(() => undefined)
      .finally(() => {
        this.backgroundRefreshP = undefined;
      });
    this.backgroundRefreshP = p;
  }

  private tryPrepareOrderSync(params: FastStreamTaskParams):
    | {
        readonly orderSequence: bigint;
        readonly context?: TaskOrderChainContext;
        readonly pricing?: ProfilePricing;
        readonly seqCached: true;
      }
    | undefined {
    const nowMs = Date.now();
    if (this.nextSequence === undefined && params.orderSequence === undefined) {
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

    // If this client is a real TrueOpenClient requiring profile pricing and we don't have it cached yet,
    // let the cold path fetch and cache it once so steady-state task #2+ is 0ms.
    const profileKey = `${params.order.modelId}:${params.order.profileVersion}`;
    const pricing = params.pricing ?? this.cachedPricing.get(profileKey);
    const needsRealClientReads =
      this.client instanceof TrueOpenClient &&
      this.client.openTask === TrueOpenClient.prototype.openTask;
    if (needsRealClientReads && (useContext === undefined || pricing === undefined || this.cachedSession === undefined)) {
      return undefined;
    }

    const orderSequence = params.orderSequence ?? this.nextSequence!;
    if (params.orderSequence === undefined) {
      this.nextSequence = orderSequence + 1n;
    }

    return {
      orderSequence,
      ...(useContext !== undefined ? { context: useContext } : {}),
      ...(pricing !== undefined ? { pricing } : {}),
      seqCached: true,
    };
  }

  private async prepareOrderColdOrResync(
    params: FastStreamTaskParams,
    forceResync: boolean,
  ): Promise<{
    readonly orderSequence: bigint;
    readonly context?: TaskOrderChainContext;
    readonly pricing?: ProfilePricing;
    readonly seqCached: boolean;
  }> {
    const cfg = this.client.config;
    const hub = cfg?.hub;
    const chain = cfg?.chain;
    const profileKey = `${params.order.modelId}:${params.order.profileVersion}`;

    const needSession = forceResync || (params.orderSequence === undefined && this.nextSequence === undefined) || this.cachedSession === undefined;
    const needContext = forceResync || params.context === undefined;
    const needPricing = params.pricing === undefined && !this.cachedPricing.has(profileKey) && hub?.getProfile !== undefined;

    const [freshSession, freshResolved, freshHeight, freshPricing] = await Promise.all([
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
    ]);

    if (freshSession !== undefined) {
      this.cachedSession = freshSession;
      if (forceResync || this.nextSequence === undefined) {
        this.nextSequence = freshSession.nextExpectedSequence;
      }
    } else if (this.nextSequence === undefined) {
      this.nextSequence = 0n;
    }

    const latestH = freshResolved?.context.latestHeight ?? freshHeight;
    if (latestH !== undefined) {
      this.cachedHeight = { height: latestH, atMs: Date.now() };
    }
    if (freshResolved !== undefined) {
      this.cachedContext = freshResolved.context;
      this.cachedBuilderSet = freshResolved.builderSet;
    }
    if (freshPricing !== undefined) {
      this.cachedPricing.set(profileKey, freshPricing);
    }

    const orderSequence = params.orderSequence ?? this.nextSequence!;
    if (params.orderSequence === undefined) {
      this.nextSequence = orderSequence + 1n;
    }
    const context = params.context ?? this.cachedContext;
    const pricing = params.pricing ?? this.cachedPricing.get(profileKey);

    return {
      orderSequence,
      ...(context !== undefined ? { context } : {}),
      ...(pricing !== undefined ? { pricing } : {}),
      seqCached: false,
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
    let prepMs = 0;
    let seqCached = false;
    let resyncedSequence = false;

    try {
      // 1. Zero-RTT Steady-State Order Prep (0 awaits when cache is warm!).
      const syncPrep = this.tryPrepareOrderSync(params);
      let prep: {
        readonly orderSequence: bigint;
        readonly context?: TaskOrderChainContext;
        readonly pricing?: ProfilePricing;
        readonly seqCached: boolean;
      };
      if (syncPrep !== undefined) {
        prep = syncPrep;
        prepMs = 0;
        seqCached = true;
      } else {
        const tPrep0 = performance.now();
        prep = await this.prepareOrderColdOrResync(params, false);
        prepMs = Math.max(0, Math.round(performance.now() - tPrep0));
        seqCached = prep.seqCached;
      }

      const baseIdempotencyKey = params.idempotencyKey ?? generateIdempotencyKey();
      const submitClient = this.getOrderSubmitClient();

      const buildOpenParams = (
        pState: { orderSequence: bigint; context?: TaskOrderChainContext; pricing?: ProfilePricing },
        idemKey: string,
      ): OpenTaskParams => ({
        sessionId: this.sessionId,
        orderSequence: pState.orderSequence,
        order: params.order,
        idempotencyKey: idemKey,
        ...(pState.context !== undefined ? { context: pState.context } : {}),
        ...(pState.pricing !== undefined ? { pricing: pState.pricing } : {}),
        ...(params.ackTimeoutMs !== undefined ? { ackTimeoutMs: params.ackTimeoutMs } : {}),
        ...(params.signal !== undefined ? { signal: params.signal } : {}),
      });

      let openRes: OpenTaskResult;
      let usedOrderSequence = prep.orderSequence;
      try {
        openRes = await submitClient.openTask(buildOpenParams(prep, baseIdempotencyKey));
      } catch (openErr) {
        if (Boolean(params.signal?.aborted)) throw aborted();
        if (params.orderSequence === undefined && isSequenceMismatchError(openErr)) {
          // Automatic 1-RTT parallel resync on optimistic sequence drift.
          resyncedSequence = true;
          const tResync0 = performance.now();
          const resynced = await this.prepareOrderColdOrResync(params, true);
          prepMs += Math.max(0, Math.round(performance.now() - tResync0));
          usedOrderSequence = resynced.orderSequence;
          openRes = await submitClient.openTask(
            buildOpenParams(resynced, nextRetryIdempotencyKey(baseIdempotencyKey)),
          );
        } else {
          // Roll back optimistic sequence increment if this order failed locally before landing.
          if (params.orderSequence === undefined && this.nextSequence === usedOrderSequence + 1n) {
            this.nextSequence = usedOrderSequence;
          }
          throw openErr;
        }
      }

      // Sync cache facts learned from openRes so Task #2 has 0ms prep even without an explicit warmup().
      if (openRes.context !== undefined) {
        this.cachedContext = openRes.context;
        if (this.cachedHeight === undefined || openRes.context.latestHeight >= this.cachedHeight.height) {
          this.cachedHeight = { height: openRes.context.latestHeight, atMs: Date.now() };
        }
      }
      if (params.orderSequence === undefined && this.nextSequence === undefined) {
        this.nextSequence = openRes.orderSequence + 1n;
      }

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

      // Fallback when openRes has 0 builders (e.g. idempotent RECORDED replay).
      if (acceptedBuilders.length === 0) {
        const streamOpts: StreamOutputParams = {
          sessionId: this.sessionId,
          taskId: openRes.taskId,
          ...(openRes.status !== OpenTaskStatusV1.RECORDED && openRes.builders.length > 0
            ? { beforeRecord: openRes }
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
            beforeRecord: openRes,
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
          const recovered = await this.tryFetchTerminalOutputFallback(openRes, acceptedBuilders);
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

              // Mid-stream failover across remaining Builders or terminal fetchTaskOutput.
              const failoverEvents = await this.failoverAfterMidStreamDrop({
                openRes,
                failedBuilder: winner.builder.address,
                acceptedBuilders,
                lastCheckpoint: winner.checkpoint,
                yieldedChunks,
                winnerRecorded,
                params,
                signal: lifeAbort.signal,
              });
              for (const ev of failoverEvents) {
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

  private async failoverAfterMidStreamDrop(ctx: {
    readonly openRes: OpenTaskResult;
    readonly failedBuilder: string;
    readonly acceptedBuilders: readonly OpenTaskBuilderResult[];
    readonly lastCheckpoint: OutputStreamVerifierCheckpoint | undefined;
    readonly yieldedChunks: number;
    readonly winnerRecorded: boolean;
    readonly params: FastStreamTaskParams;
    readonly signal: AbortSignal;
  }): Promise<OutputStreamEvent[]> {
    const { openRes, failedBuilder, acceptedBuilders, lastCheckpoint, yieldedChunks, winnerRecorded, params, signal } =
      ctx;
    const remaining = acceptedBuilders.filter((b) => b.address !== failedBuilder);
    const canResumeCheckpoint = winnerRecorded && lastCheckpoint !== undefined && yieldedChunks > 0;

    for (const candidateBuilder of remaining) {
      if (signal.aborted) break;
      const bc = this.getOrCreateBuilderClient(candidateBuilder);
      const ac = new AbortController();
      const onAbort = (): void => ac.abort();
      signal.addEventListener('abort', onAbort, { once: true });
      const collected: OutputStreamEvent[] = [];
      try {
        if (!canResumeCheckpoint && yieldedChunks > 0) {
          collected.push({
            kind: 'reset',
            previousDispatchTicketHash:
              lastCheckpoint?.dispatchTicketHash !== undefined ? hash32Text(lastCheckpoint.dispatchTicketHash) : '',
            dispatchTicketHash: '',
          });
        }
        const stream = bc.streamOutput({
          sessionId: this.sessionId,
          taskId: openRes.taskId,
          builderAddress: candidateBuilder.address,
          ...(canResumeCheckpoint ? { checkpoint: lastCheckpoint! } : { beforeRecord: openRes }),
          ...(params.admissionWait !== undefined ? { admissionWait: params.admissionWait } : {}),
          ...(params.idleTimeoutMs !== undefined ? { idleTimeoutMs: params.idleTimeoutMs } : {}),
          ...(params.finSignaturePolicy !== undefined ? { finSignaturePolicy: params.finSignaturePolicy } : {}),
          ...(params.ack !== undefined ? { ack: params.ack } : {}),
          ...(params.onCheckpoint !== undefined ? { onCheckpoint: params.onCheckpoint } : {}),
          signal: ac.signal,
        });
        for await (const ev of stream) {
          collected.push(ev);
        }
        if (collected.some((e) => e.kind === 'fin')) {
          return collected;
        }
      } catch {
        // Try next remaining Builder or terminal fetchTaskOutput.
      } finally {
        signal.removeEventListener('abort', onAbort);
        ac.abort();
      }
    }

    const terminal = await this.tryFetchTerminalOutputFallback(openRes, acceptedBuilders);
    if (terminal !== undefined) {
      if (yieldedChunks > 0) {
        return [
          {
            kind: 'reset',
            previousDispatchTicketHash:
              lastCheckpoint?.dispatchTicketHash !== undefined ? hash32Text(lastCheckpoint.dispatchTicketHash) : '',
            dispatchTicketHash: '',
          },
          ...terminal,
        ];
      }
      return terminal;
    }

    return [];
  }

  private async tryFetchTerminalOutputFallback(
    openRes: OpenTaskResult,
    acceptedBuilders: readonly OpenTaskBuilderResult[],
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
        events.push({
          kind: 'fin',
          attested: true,
          finishReason: got.finishReason ?? FinishReasonV1.EOS_TOKEN,
          recorded: true,
        });
        return events;
      } catch {
        // Try next Builder.
      }
    }
    return undefined;
  }
}
