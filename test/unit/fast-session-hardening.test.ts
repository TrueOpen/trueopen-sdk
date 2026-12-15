import { Code, ConnectError, createRouterTransport } from '@connectrpc/connect';
import type { Transport } from '@connectrpc/connect';
import { secp256k1 } from '@noble/curves/secp256k1';
import { randomBytes } from '@noble/hashes/utils';
import { describe, expect, it } from 'vitest';
import { TrueOpenClient } from '../../src/client';
import type {
  FacadeHubReader,
  OpenTaskParams,
  OpenTaskResult,
  OutputStreamEvent,
} from '../../src/client';
import { sha256 } from '../../src/codec/hash';
import { hash32Text } from '../../src/codec/hash32';
import { TrueOpenError } from '../../src/errors/errors';
import {
  DEFAULT_FAST_METADATA_TTL_MS,
  DEFAULT_FAST_SEQUENCE_LOCK_TIMEOUT_MS,
  FastInferenceSession,
} from '../../src/fast-session';
import { OpenTaskStatusV1 } from '../../src/gen/nexus/v1/dispatch_pb.js';
import { IngressAPI } from '../../src/gen/nexus/v1/ingress_pb.js';
import type { OpenTaskRequest } from '../../src/gen/nexus/v1/ingress_pb.js';
import { FinishReasonV1 } from '../../src/gen/task/v1/evidence_pb.js';
import type { OpenTaskStore, SentOrderRecord } from '../../src/order/open-task-store';
import { deriveTaskId } from '../../src/order/order-signing';
import { defaultGenerationParams } from '../../src/order/task-order-input';
import type { TaskOrderIntent } from '../../src/order/task-order-input';
import { DEADLINE_LATENCY_CLASS, TASK_TYPE } from '../../src/order/task-order';
import { outputHash as outputMmrRoot } from '../../src/output/output-commitment';
import { ethSecp256k1Address } from '../../src/signer/eth-secp256k1';
import { privateKeyTypedDataSigner } from '../../src/signer/typed-data-signer';
import type { ChainClient } from '../../src/transport/chain-client';
import { BUCKET_KIND } from '../../src/types/hub';
import type { ChainTaskSnapshot, StreamStateView } from '../../src/types/node';

const CHAIN_ID = 'trueopen-localnet-1';
const SESSION_ID = hash32Text(new Uint8Array(32).fill(0x9b));
const MODEL_ID = hash32Text(new Uint8Array(32).fill(0x41));
const PROFILE_VERSION = 1n;

const randomPriv = (): Uint8Array => {
  const k = randomBytes(32);
  k[0] = (k[0]! & 0x7f) | 0x01;
  return k;
};
const pub = (k: Uint8Array): Uint8Array => secp256k1.getPublicKey(k, true);

const USER_PRIV = randomPriv();
const USER_ADDR = ethSecp256k1Address(pub(USER_PRIV), 'trueopen');
const BUILDER_0 = ethSecp256k1Address(pub(randomPriv()), 'trueopen');
const BUILDER_1 = ethSecp256k1Address(pub(randomPriv()), 'trueopen');
const WORKER = ethSecp256k1Address(pub(randomPriv()), 'trueopen');

const GEN_LIMITS = {
  maxOutputTokens: 8192n,
  topKMax: 256n,
  stopSequenceMaxItems: 8n,
  stopSequenceMaxBytesEach: 64n,
  stopSequenceMaxTotalBytes: 256n,
  stopTokenMaxItems: 8n,
};

function makeOrderIntent(prompt: string): TaskOrderIntent {
  return {
    modelId: MODEL_ID,
    profileVersion: Number(PROFILE_VERSION),
    taskType: TASK_TYPE.TEXT_GENERATION,
    payload: new TextEncoder().encode(prompt),
    inputBucket: 1,
    outputBudgetBucket: 1,
    generationParams: defaultGenerationParams(128n, 30_000n),
    amounts: {
      priceBid: { atomicUnits: '10000' },
      maxFee: { atomicUnits: '50000' },
      assignmentPriorityFee: { atomicUnits: '0' },
      txFeeReserve: { atomicUnits: '1000' },
    },
    earliestSubmitHeight: 100n,
    orderExpireHeight: 120n,
    latencyClass: DEADLINE_LATENCY_CLASS.FAST,
  };
}

describe('FastInferenceSession Audit Hardening (S-1..S-8 & R2-SDK-01..03)', () => {
  const makeMockStreamClient = (textByTaskId: Map<string, string>) => ({
    async *streamOutput(p: { taskId: string }): AsyncGenerator<OutputStreamEvent, void, undefined> {
      const text = textByTaskId.get(p.taskId) ?? 'ok';
      const bytes = new TextEncoder().encode(text);
      yield {
        kind: 'chunk',
        seq: 0n,
        text,
        mmrRoot: outputMmrRoot([bytes]),
        recorded: true,
      };
      yield {
        kind: 'fin',
        attested: true,
        finishReason: FinishReasonV1.EOS_TOKEN,
        recorded: true,
      };
    },
  });

  it('[R2-SDK-01(a) + B/S-1 + B/S-8 + R2-SDK-03] never double-orders on ambiguous ack timeout after chain landing, invalidates cache, and replays idempotently under the same idempotencyKey', async () => {
    expect(DEFAULT_FAST_METADATA_TTL_MS).toBe(30_000);
    expect(DEFAULT_FAST_SEQUENCE_LOCK_TIMEOUT_MS).toBe(15_000);

    let chainNextSeq = 0n;
    let sessionQueries = 0;
    const textByTask = new Map<string, string>();
    const landedBySeq = new Map<bigint, { readonly idempotencyKey: string; readonly payloadHash: string; readonly res: OpenTaskResult }>();
    const submittedOrders: Array<{ readonly idempotencyKey: string; readonly seq: bigint }> = [];

    const chain: ChainClient = {
      async querySession(): Promise<StreamStateView> {
        sessionQueries++;
        return {
          sessionId: SESSION_ID,
          owner: USER_ADDR,
          status: 'ACTIVE',
          boundBuilder: BUILDER_0,
          balance: '10000000',
          nextExpectedSequence: chainNextSeq,
          lastActiveHeight: 100n,
          openPendingCount: 0n,
          sessionKeyExpiryHeight: 0n,
          sessionKeySpendCap: '0',
          sessionKeySpent: '0',
          sessionKeySetHeight: 0n,
        };
      },
      querySessionNonce: async () => ({ nextSessionNonce: 1n }),
      createSession: async () => {
        throw new Error('unused');
      },
      cancelOrder: async () => {
        throw new Error('unused');
      },
      updateSessionKey: async () => {
        throw new Error('unused');
      },
    };

    const hub: FacadeHubReader = {
      getLatestHeight: async () => 100n,
      getBusinessDenom: async () => 'uusdc',
      getBuilderSetAtHeight: async () => ({
        builderSetId: 'set-1',
        builderSetVersion: 1n,
        builders: BUILDER_0,
        effectiveHeight: 1n,
        setHash: hash32Text(sha256(new TextEncoder().encode('bset-r2-01a'))),
      }),
      getServiceDescriptor: async (addr: string) => ({
        participantType: 'PARTICIPANT_TYPE_BUILDER',
        participantId: addr,
        descriptorVersion: 1n,
        descriptorHash: `0x${'11'.repeat(32)}`,
        updatedHeight: 1n,
        endpoints: [
          {
            endpointKind: 'SERVICE_ENDPOINT_KIND_NEXUS_GRPC',
            protocolVersion: 'v1',
            uri: `https://nexus-${addr.slice(0, 14)}.trueopen.test`,
            tlsPubkeyHash: `0x${'22'.repeat(32)}`,
          },
        ],
      }),
      getParameterBucket: async (kind) => ({
        bucketKind: kind,
        bucketKey: 'default',
        version: 1n,
        currentVersion: 1n,
        effectiveHeight: 1n,
        timeoutEntries: kind === BUCKET_KIND.TIMEOUT ? [{ upperWorkUnitsInclusive: 10_000n, timeoutBlocks: 20n }] : [],
      }),
      getTaskGenerationLimits: async () => GEN_LIMITS,
      getProfile: async () =>
        ({
          modelId: MODEL_ID,
          profileVersion: PROFILE_VERSION,
          runtimeClass: 'CAUSAL_LM_PREFILL_LOGPROBS_V1',
          pricing: { initialOutputPrice: 10_000n, minOrderValue: 1n, verifyRatioBps: 0n },
        }) as never,
    };

    const client = new TrueOpenClient({
      chainId: CHAIN_ID,
      userAddress: USER_ADDR,
      wallet: privateKeyTypedDataSigner(USER_PRIV),
      signatureChainId: 1n,
      chain,
      hub,
      ingressTransport: createRouterTransport(() => {}),
    });

    let simulateLostAckAfterLanding = true;
    const recordedKeyToSeq = new Map<string, { readonly seq: bigint; readonly payloadHash: string }>();

    client.openTask = async (p: OpenTaskParams): Promise<OpenTaskResult> => {
      const seq = p.orderSequence!;
      const payloadHash = hash32Text(sha256(p.order.payload));

      // Enforce TrueOpenClient checkRecordedParams contract on idempotency key reuse!
      const priorRecord = recordedKeyToSeq.get(p.idempotencyKey);
      if (priorRecord !== undefined) {
        if (priorRecord.seq !== seq || priorRecord.payloadHash !== payloadHash) {
          throw new TrueOpenError(
            'SDK_LOCAL',
            'SDK_LOCAL_IDEMPOTENCY_KEY_REUSED',
            `idempotency_key ${p.idempotencyKey} was recorded for seq ${priorRecord.seq}, got seq ${seq}`,
          );
        }
        const landed = landedBySeq.get(seq);
        if (landed !== undefined && chainNextSeq > seq) {
          return {
            ...landed.res,
            status: OpenTaskStatusV1.RECORDED,
          };
        }
      } else {
        recordedKeyToSeq.set(p.idempotencyKey, { seq, payloadHash });
      }

      submittedOrders.push({ idempotencyKey: p.idempotencyKey, seq });
      if (seq !== chainNextSeq) {
        throw new TrueOpenError('NEXUS_INGRESS', 'NEXUS_INGRESS_ORDER_STALE', `expected ${chainNextSeq}, got ${seq}`);
      }

      // Order lands on chain (nextExpectedSequence advances 0n -> 1n), then ack times out!
      chainNextSeq = seq + 1n;
      const tid = deriveTaskId(SESSION_ID, seq);
      textByTask.set(tid, `landed-${seq.toString(10)}`);
      const res: OpenTaskResult = {
        taskId: tid,
        sessionId: SESSION_ID,
        accepted: true,
        status: 1,
        reason: '',
        taskHash: hash32Text(sha256(new TextEncoder().encode(tid))),
        context: p.context ?? {
          chainId: CHAIN_ID,
          sessionAnchorHeight: 100n,
          builderSetId: 'set-1',
          builderSetHash: `0x${'33'.repeat(32)}`,
          timeoutBucketVersion: 1n,
          generationLimits: GEN_LIMITS,
          latestHeight: 100n,
        },
        feeDenom: 'uusdc',
        orderSequence: seq,
        orderSignedBy: 'wallet',
        maxFee: 50_000n,
        earliestSubmitHeight: 100n,
        orderExpireHeight: 120n,
        endpointsTried: 1,
        builders: [
          {
            address: BUILDER_0,
            rank: 1,
            serviceEndpoint: `https://nexus-${BUILDER_0.slice(0, 14)}.trueopen.test`,
            tlsPubkeyHash: `0x${'22'.repeat(32)}`,
            ack: { taskId: tid, sessionId: SESSION_ID, accepted: true, status: 1, reason: '' },
          },
        ],
        unresolvedBuilders: [],
        retryParams: p,
      };
      landedBySeq.set(seq, { idempotencyKey: p.idempotencyKey, payloadHash, res });

      if (simulateLostAckAfterLanding) {
        simulateLostAckAfterLanding = false;
        throw new ConnectError('OpenTask ack deadline exceeded (30000ms)', Code.DeadlineExceeded);
      }
      return res;
    };

    const fastSession = new FastInferenceSession({
      client,
      sessionId: SESSION_ID,
      defaultModel: { modelId: MODEL_ID, profileVersion: Number(PROFILE_VERSION) },
      builderClientFactory: () => makeMockStreamClient(textByTask),
    });

    await fastSession.warmup();
    expect(sessionQueries).toBe(1);

    // 1. First call times out AFTER order 0n landed on chain: MUST NOT auto-place a second order at 1n!
    await expect(
      fastSession.runTask({
        order: makeOrderIntent('charge-once-only'),
        idempotencyKey: 'idem-ack-lost-0',
      }),
    ).rejects.toThrow(/deadline exceeded/i);

    expect(submittedOrders).toEqual([{ idempotencyKey: 'idem-ack-lost-0', seq: 0n }]);
    expect(chainNextSeq).toBe(1n);

    // 2. Caller retries with the exact same `idempotencyKey: 'idem-ack-lost-0'` -> re-checks fresh chain state
    // (because cache was invalidated!) and replays sequence 0n (`RECORDED`) without SDK_LOCAL_IDEMPOTENCY_KEY_REUSED
    // and without placing a new order!
    const queriesBeforeRetry = sessionQueries;
    const replayed = await fastSession.runTask({
      order: makeOrderIntent('charge-once-only'),
      idempotencyKey: 'idem-ack-lost-0',
    });
    expect(sessionQueries).toBeGreaterThan(queriesBeforeRetry);
    expect(replayed.orderSequence).toBe(0n);
    expect(replayed.text).toBe('landed-0');
    expect(submittedOrders).toHaveLength(1); // STILL only 1 order ever placed!

    // 3. Subsequent distinct order proceeds cleanly at sequence 1n!
    const nextRes = await fastSession.runTask({
      order: makeOrderIntent('second-distinct-order'),
      idempotencyKey: 'idem-distinct-1',
    });
    expect(nextRes.orderSequence).toBe(1n);
    expect(nextRes.text).toBe('landed-1');
    expect(submittedOrders).toEqual([
      { idempotencyKey: 'idem-ack-lost-0', seq: 0n },
      { idempotencyKey: 'idem-distinct-1', seq: 1n },
    ]);
  });

  it('[R2-SDK-01(b) + B/S-1 + R2-SDK-03 + R3-SDK-03] retries NEXUS_INGRESS_SESSION_BOUND_ELSEWHERE only when chain sequence is still N, reusing exact (K, N) without SDK_LOCAL_IDEMPOTENCY_KEY_REUSED', async () => {
    let activeBoundBuilder = BUILDER_0;
    let chainNextSeq = 0n;
    let sessionQueries = 0;
    let openAttempts = 0;
    const textByTask = new Map<string, string>();
    const recordedByKey = new Map<string, { readonly seq: bigint; res?: OpenTaskResult }>();

    const chain: ChainClient = {
      async querySession(): Promise<StreamStateView> {
        sessionQueries++;
        return {
          sessionId: SESSION_ID,
          owner: USER_ADDR,
          status: 'ACTIVE',
          boundBuilder: activeBoundBuilder,
          balance: '10000000',
          nextExpectedSequence: chainNextSeq,
          lastActiveHeight: 100n,
          openPendingCount: 0n,
          sessionKeyExpiryHeight: 0n,
          sessionKeySpendCap: '0',
          sessionKeySpent: '0',
          sessionKeySetHeight: 0n,
        };
      },
      querySessionNonce: async () => ({ nextSessionNonce: 1n }),
      createSession: async () => {
        throw new Error('unused');
      },
      cancelOrder: async () => {
        throw new Error('unused');
      },
      updateSessionKey: async () => {
        throw new Error('unused');
      },
    };

    const hub: FacadeHubReader = {
      getLatestHeight: async () => 100n,
      getBusinessDenom: async () => 'uusdc',
      getBuilderSetAtHeight: async () => ({
        builderSetId: 'set-1',
        builderSetVersion: 1n,
        builders: `${BUILDER_0},${BUILDER_1}`,
        effectiveHeight: 1n,
        setHash: hash32Text(sha256(new TextEncoder().encode('bset-s1'))),
      }),
      getServiceDescriptor: async (addr: string) => ({
        participantType: 'PARTICIPANT_TYPE_BUILDER',
        participantId: addr,
        descriptorVersion: 1n,
        descriptorHash: `0x${'11'.repeat(32)}`,
        updatedHeight: 1n,
        endpoints: [
          {
            endpointKind: 'SERVICE_ENDPOINT_KIND_NEXUS_GRPC',
            protocolVersion: 'v1',
            uri: `https://nexus-${addr.slice(0, 14)}.trueopen.test`,
            tlsPubkeyHash: `0x${'22'.repeat(32)}`,
          },
        ],
      }),
      getParameterBucket: async (kind) => ({
        bucketKind: kind,
        bucketKey: 'default',
        version: 1n,
        currentVersion: 1n,
        effectiveHeight: 1n,
        timeoutEntries: kind === BUCKET_KIND.TIMEOUT ? [{ upperWorkUnitsInclusive: 10_000n, timeoutBlocks: 20n }] : [],
      }),
      getTaskGenerationLimits: async () => GEN_LIMITS,
      getProfile: async () =>
        ({
          modelId: MODEL_ID,
          profileVersion: PROFILE_VERSION,
          runtimeClass: 'CAUSAL_LM_PREFILL_LOGPROBS_V1',
          pricing: { initialOutputPrice: 10_000n, minOrderValue: 1n, verifyRatioBps: 0n },
        }) as never,
    };

    const client = new TrueOpenClient({
      chainId: CHAIN_ID,
      userAddress: USER_ADDR,
      wallet: privateKeyTypedDataSigner(USER_PRIV),
      signatureChainId: 1n,
      chain,
      hub,
      ingressTransport: createRouterTransport(() => {}),
    });

    let simulateStaleBindingOnce = false;
    client.openTask = async (p: OpenTaskParams): Promise<OpenTaskResult> => {
      openAttempts++;
      const seq = p.orderSequence ?? 0n;
      const prior = recordedByKey.get(p.idempotencyKey);
      if (prior !== undefined && prior.seq !== seq) {
        throw new TrueOpenError(
          'SDK_LOCAL',
          'SDK_LOCAL_IDEMPOTENCY_KEY_REUSED',
          `key ${p.idempotencyKey} bound to seq ${prior.seq}, got ${seq}`,
        );
      }
      if (prior?.res !== undefined) {
        return prior.res;
      }
      recordedByKey.set(p.idempotencyKey, { seq });

      if (simulateStaleBindingOnce) {
        simulateStaleBindingOnce = false;
        activeBoundBuilder = BUILDER_1;
        // Pre-broadcast rejection using the exact code emitted by nexus/internal/inflight/errors.go:25:
        throw new TrueOpenError(
          'NEXUS_INGRESS',
          'NEXUS_INGRESS_SESSION_BOUND_ELSEWHERE',
          'session boundBuilder moved to BUILDER_1',
        );
      }

      chainNextSeq = seq + 1n;
      const tid = deriveTaskId(SESSION_ID, seq);
      textByTask.set(tid, `reply-${seq.toString(10)}-${activeBoundBuilder.slice(-4)}`);
      const res: OpenTaskResult = {
        taskId: tid,
        sessionId: SESSION_ID,
        accepted: true,
        status: 1,
        reason: '',
        taskHash: hash32Text(sha256(new TextEncoder().encode(tid))),
        context: p.context!,
        feeDenom: 'uusdc',
        orderSequence: seq,
        orderSignedBy: 'wallet',
        maxFee: 50_000n,
        earliestSubmitHeight: 100n,
        orderExpireHeight: 120n,
        endpointsTried: 1,
        builders: [
          {
            address: activeBoundBuilder,
            rank: 1,
            serviceEndpoint: `https://nexus-${activeBoundBuilder.slice(0, 14)}.trueopen.test`,
            tlsPubkeyHash: `0x${'22'.repeat(32)}`,
            ack: { taskId: tid, sessionId: SESSION_ID, accepted: true, status: 1, reason: '' },
          },
        ],
        unresolvedBuilders: [],
        retryParams: p,
      };
      recordedByKey.set(p.idempotencyKey, { seq, res });
      return res;
    };

    const fastSession = new FastInferenceSession({
      client,
      sessionId: SESSION_ID,
      defaultModel: { modelId: MODEL_ID, profileVersion: Number(PROFILE_VERSION) },
      metadataTtlMs: 40,
      builderClientFactory: () => makeMockStreamClient(textByTask),
    });

    await fastSession.warmup();
    expect(sessionQueries).toBe(1);

    simulateStaleBindingOnce = true;
    const recovered = await fastSession.runTask({
      order: makeOrderIntent('after takeover'),
      idempotencyKey: 'idem-takeover-0',
    });
    expect(openAttempts).toBe(2);
    expect(sessionQueries).toBeGreaterThanOrEqual(2);
    expect(recovered.orderSequence).toBe(0n);
    expect(recovered.text).toBe(`reply-0-${BUILDER_1.slice(-4)}`);

    // [R2-SDK-03] Caller retry with the same `idempotencyKey: 'idem-takeover-0'` sees `(idem-takeover-0, 0n)` cleanly!
    const replayed = await fastSession.runTask({
      order: makeOrderIntent('after takeover'),
      idempotencyKey: 'idem-takeover-0',
    });
    expect(replayed.orderSequence).toBe(0n);
    expect(replayed.text).toBe(`reply-0-${BUILDER_1.slice(-4)}`);
    expect(fastSession.peekNextOrderSequence).toBe(1n);

    // Bounded metadataTtlMs expiry check
    const queriesBeforeTtl = sessionQueries;
    await new Promise((r) => setTimeout(r, 55));
    await fastSession.warmup();
    expect(sessionQueries).toBeGreaterThan(queriesBeforeTtl);
  });

  it('[S-2] does not freeze cachedHeight.atMs during high-frequency <heightTtlMs openTask bursts', async () => {
    let chainHeight = 100n;
    let heightReads = 0;
    const textByTask = new Map<string, string>();

    const hub: FacadeHubReader = {
      getLatestHeight: async () => {
        heightReads++;
        return chainHeight;
      },
      getBuilderSetAtHeight: async () => ({
        builderSetId: 'set-1',
        builderSetVersion: 1n,
        builders: BUILDER_0,
        effectiveHeight: 1n,
        setHash: hash32Text(sha256(new TextEncoder().encode('bset-s2'))),
      }),
      getServiceDescriptor: async (addr: string) => ({
        participantType: 'PARTICIPANT_TYPE_BUILDER',
        participantId: addr,
        descriptorVersion: 1n,
        descriptorHash: `0x${'11'.repeat(32)}`,
        updatedHeight: 1n,
        endpoints: [
          {
            endpointKind: 'SERVICE_ENDPOINT_KIND_NEXUS_GRPC',
            protocolVersion: 'v1',
            uri: 'https://nexus-0.trueopen.test',
            tlsPubkeyHash: `0x${'22'.repeat(32)}`,
          },
        ],
      }),
      getParameterBucket: async (kind) => ({
        bucketKind: kind,
        bucketKey: 'default',
        version: 1n,
        currentVersion: 1n,
        effectiveHeight: 1n,
        timeoutEntries: kind === BUCKET_KIND.TIMEOUT ? [{ upperWorkUnitsInclusive: 10_000n, timeoutBlocks: 20n }] : [],
      }),
      getTaskGenerationLimits: async () => GEN_LIMITS,
    };

    const client = new TrueOpenClient({
      chainId: CHAIN_ID,
      userAddress: USER_ADDR,
      wallet: privateKeyTypedDataSigner(USER_PRIV),
      signatureChainId: 1n,
      chain: {
        querySession: async () => ({
          sessionId: SESSION_ID,
          owner: USER_ADDR,
          status: 'ACTIVE',
          boundBuilder: BUILDER_0,
          balance: '10000000',
          nextExpectedSequence: 0n,
          lastActiveHeight: chainHeight,
          openPendingCount: 0n,
          sessionKeyExpiryHeight: 0n,
          sessionKeySpendCap: '0',
          sessionKeySpent: '0',
          sessionKeySetHeight: 0n,
        }),
        querySessionNonce: async () => ({ nextSessionNonce: 1n }),
        createSession: async () => {
          throw new Error('unused');
        },
        cancelOrder: async () => {
          throw new Error('unused');
        },
        updateSessionKey: async () => {
          throw new Error('unused');
        },
      },
      hub,
      ingressTransport: createRouterTransport(() => {}),
    });

    const observedHeights: bigint[] = [];
    client.openTask = async (p: OpenTaskParams): Promise<OpenTaskResult> => {
      const seq = p.orderSequence ?? 0n;
      const tid = deriveTaskId(SESSION_ID, seq);
      observedHeights.push(p.context!.latestHeight);
      textByTask.set(tid, 'ok');
      return {
        taskId: tid,
        sessionId: SESSION_ID,
        accepted: true,
        status: 1,
        reason: '',
        taskHash: hash32Text(sha256(new TextEncoder().encode(tid))),
        context: p.context!,
        feeDenom: 'uusdc',
        orderSequence: seq,
        orderSignedBy: 'wallet',
        maxFee: 50_000n,
        earliestSubmitHeight: p.context!.latestHeight,
        orderExpireHeight: p.context!.latestHeight + 20n,
        endpointsTried: 1,
        builders: [
          {
            address: BUILDER_0,
            rank: 1,
            serviceEndpoint: 'https://nexus-0.trueopen.test',
            tlsPubkeyHash: `0x${'22'.repeat(32)}`,
            ack: { taskId: tid, sessionId: SESSION_ID, accepted: true, status: 1, reason: '' },
          },
        ],
        unresolvedBuilders: [],
        retryParams: p,
      };
    };

    const fastSession = new FastInferenceSession({
      client,
      sessionId: SESSION_ID,
      heightTtlMs: 80,
      maxStaleHeightMs: 500,
      builderClientFactory: () => makeMockStreamClient(textByTask),
    });

    await fastSession.warmup();
    chainHeight = 108n;
    const readsAfterWarmup = heightReads;

    for (let i = 0; i < 6; i++) {
      await fastSession.runTask({ order: makeOrderIntent(`burst-${i}`) });
      await new Promise((r) => setTimeout(r, 30));
    }

    expect(heightReads).toBeGreaterThan(readsAfterWarmup);
    expect(observedHeights.at(-1)).toBe(108n);
  });

  it('[S-3 + R2-SDK-02] serializes cold async querySession + openTask interleaving without collision, and immediately cancels/times out queued lock waiters without breaking FIFO handoff', async () => {
    let chainNextSeq = 0n;
    let querySessionCalls = 0;
    const submittedSeqs: bigint[] = [];
    const textByTask = new Map<string, string>();

    const client = new TrueOpenClient({
      chainId: CHAIN_ID,
      userAddress: USER_ADDR,
      wallet: privateKeyTypedDataSigner(USER_PRIV),
      signatureChainId: 1n,
      chain: {
        async querySession(): Promise<StreamStateView> {
          querySessionCalls++;
          // Artificial 20ms async delay on cold sequence read: without withOrderSequenceLock,
          // all 4 concurrent cold callers would read `nextExpectedSequence = 0n` and collide!
          await new Promise((r) => setTimeout(r, 20));
          return {
            sessionId: SESSION_ID,
            owner: USER_ADDR,
            status: 'ACTIVE',
            boundBuilder: BUILDER_0,
            balance: '10000000',
            nextExpectedSequence: chainNextSeq,
            lastActiveHeight: 100n,
            openPendingCount: 0n,
            sessionKeyExpiryHeight: 0n,
            sessionKeySpendCap: '0',
            sessionKeySpent: '0',
            sessionKeySetHeight: 0n,
          };
        },
        querySessionNonce: async () => ({ nextSessionNonce: 1n }),
        createSession: async () => {
          throw new Error('unused');
        },
        cancelOrder: async () => {
          throw new Error('unused');
        },
        updateSessionKey: async () => {
          throw new Error('unused');
        },
      },
      hub: {
        getLatestHeight: async () => {
          await new Promise((r) => setTimeout(r, 15));
          return 100n;
        },
        getBuilderSetAtHeight: async () => ({
          builderSetId: 'set-1',
          builderSetVersion: 1n,
          builders: BUILDER_0,
          effectiveHeight: 1n,
          setHash: `0x${'33'.repeat(32)}`,
        }),
        getServiceDescriptor: async (addr: string) => ({
          participantType: 'PARTICIPANT_TYPE_BUILDER',
          participantId: addr,
          descriptorVersion: 1n,
          descriptorHash: `0x${'11'.repeat(32)}`,
          updatedHeight: 1n,
          endpoints: [
            {
              endpointKind: 'SERVICE_ENDPOINT_KIND_NEXUS_GRPC',
              protocolVersion: 'v1',
              uri: 'https://nexus-0.trueopen.test',
              tlsPubkeyHash: `0x${'22'.repeat(32)}`,
            },
          ],
        }),
        getParameterBucket: async (kind) => ({
          bucketKind: kind,
          bucketKey: 'default',
          version: 1n,
          currentVersion: 1n,
          effectiveHeight: 1n,
          timeoutEntries: kind === BUCKET_KIND.TIMEOUT ? [{ upperWorkUnitsInclusive: 10_000n, timeoutBlocks: 20n }] : [],
        }),
        getTaskGenerationLimits: async () => GEN_LIMITS,
      },
      ingressTransport: createRouterTransport(() => {}),
    });

    let slowHolderDelayMs = 15;
    client.openTask = async (p: OpenTaskParams): Promise<OpenTaskResult> => {
      const delay = slowHolderDelayMs;
      await new Promise((r) => setTimeout(r, delay));
      const seq = p.orderSequence!;
      if (seq !== chainNextSeq) {
        throw new TrueOpenError('NEXUS_INGRESS', 'NEXUS_INGRESS_ORDER_STALE', `expected ${chainNextSeq}, got ${seq}`);
      }
      chainNextSeq = seq + 1n;
      submittedSeqs.push(seq);
      const tid = deriveTaskId(SESSION_ID, seq);
      textByTask.set(tid, `concurrent-${seq.toString(10)}`);
      return {
        taskId: tid,
        sessionId: SESSION_ID,
        accepted: true,
        status: 1,
        reason: '',
        taskHash: hash32Text(sha256(new TextEncoder().encode(tid))),
        context: p.context ?? {
          chainId: CHAIN_ID,
          sessionAnchorHeight: 100n,
          builderSetId: 'set-1',
          builderSetHash: `0x${'33'.repeat(32)}`,
          timeoutBucketVersion: 1n,
          generationLimits: GEN_LIMITS,
          latestHeight: 100n,
        },
        feeDenom: 'uusdc',
        orderSequence: seq,
        orderSignedBy: 'wallet',
        maxFee: 50_000n,
        earliestSubmitHeight: 100n,
        orderExpireHeight: 120n,
        endpointsTried: 1,
        builders: [
          {
            address: BUILDER_0,
            rank: 1,
            serviceEndpoint: 'https://nexus-0.trueopen.test',
            tlsPubkeyHash: `0x${'22'.repeat(32)}`,
            ack: { taskId: tid, sessionId: SESSION_ID, accepted: true, status: 1, reason: '' },
          },
        ],
        unresolvedBuilders: [],
        retryParams: p,
      };
    };

    // NO initialOrderSequence passed: cold session (`nextSequence === undefined`)!
    const coldFastSession = new FastInferenceSession({
      client,
      sessionId: SESSION_ID,
      builderClientFactory: () => makeMockStreamClient(textByTask),
    });

    const results = await Promise.all([
      coldFastSession.runTask({ order: makeOrderIntent('c0') }),
      coldFastSession.runTask({ order: makeOrderIntent('c1') }),
      coldFastSession.runTask({ order: makeOrderIntent('c2') }),
      coldFastSession.runTask({ order: makeOrderIntent('c3') }),
    ]);

    expect(querySessionCalls).toBe(1); // Caller 1 warmed session; Callers 2..4 served from warm sequence!
    expect(submittedSeqs).toEqual([0n, 1n, 2n, 3n]);
    expect(results.map((r) => r.orderSequence)).toEqual([0n, 1n, 2n, 3n]);

    // [R2-SDK-02] Test queued waiter AbortSignal cancellation + lock timeout while lock holder is stuck (180ms):
    slowHolderDelayMs = 180;
    const holderP = coldFastSession.runTask({ order: makeOrderIntent('holder-4') });

    const abortWaiterAc = new AbortController();
    const tWait0 = performance.now();
    const cancelledWaiterP = coldFastSession.runTask({
      order: makeOrderIntent('aborted-waiter'),
      signal: abortWaiterAc.signal,
    });
    const survivingWaiterP = coldFastSession.runTask({ order: makeOrderIntent('surviving-waiter-5') });

    setTimeout(() => abortWaiterAc.abort(), 20);
    await expect(cancelledWaiterP).rejects.toThrowError(
      expect.objectContaining({ code: 'OUTPUT_STREAM_ABORTED' }),
    );
    // Must abort IMMEDIATELY while holderP (180ms) is still holding the lock!
    expect(performance.now() - tWait0).toBeLessThan(120);

    slowHolderDelayMs = 10;
    const [holderRes, survivorRes] = await Promise.all([holderP, survivingWaiterP]);
    expect(holderRes.orderSequence).toBe(4n);
    expect(survivorRes.orderSequence).toBe(5n); // FIFO handoff unbroken after middle waiter aborted!

    // Lock acquisition timeout test (`orderSequenceLockTimeoutMs = 35ms`)
    const shortLockSession = new FastInferenceSession({
      client,
      sessionId: SESSION_ID,
      initialOrderSequence: 6n,
      orderSequenceLockTimeoutMs: 35,
      builderClientFactory: () => makeMockStreamClient(textByTask),
    });
    slowHolderDelayMs = 120;
    const slowP = shortLockSession.runTask({ order: makeOrderIntent('slow-6') });
    await expect(shortLockSession.runTask({ order: makeOrderIntent('timed-out-7') })).rejects.toThrowError(
      expect.objectContaining({ code: 'FAST_SESSION_SEQUENCE_LOCK_TIMEOUT' }),
    );
    const slowDone = await slowP;
    expect(slowDone.orderSequence).toBe(6n);

    // close() immediately drains and rejects any queued sequence-lock waiters!
    const closeDrainSession = new FastInferenceSession({
      client,
      sessionId: SESSION_ID,
      initialOrderSequence: 7n,
      orderSequenceLockTimeoutMs: 10_000,
      builderClientFactory: () => makeMockStreamClient(textByTask),
    });
    slowHolderDelayMs = 80;
    const holder7 = closeDrainSession.runTask({ order: makeOrderIntent('holder-7') });
    const queued8 = closeDrainSession.runTask({ order: makeOrderIntent('queued-8') });
    const queued9 = closeDrainSession.runTask({ order: makeOrderIntent('queued-9') });
    await new Promise((r) => setTimeout(r, 10));
    closeDrainSession.close();
    await expect(queued8).rejects.toThrowError(expect.objectContaining({ code: 'OUTPUT_STREAM_ABORTED' }));
    await expect(queued9).rejects.toThrowError(expect.objectContaining({ code: 'OUTPUT_STREAM_ABORTED' }));
    await expect(holder7).resolves.toMatchObject({ orderSequence: 7n });
  });

  it('[S-4] does not fabricate FinishReasonV1.EOS_TOKEN when terminal output fallback has no Worker-signed Fin', async () => {
    const tid = deriveTaskId(SESSION_ID, 0n);
    const taskHashHex = hash32Text(sha256(new TextEncoder().encode(tid)));
    const chunkBytes = new TextEncoder().encode('truncated output without signed fin');
    const rootHex = hash32Text(outputMmrRoot([chunkBytes]));

    const client = new TrueOpenClient({
      chainId: CHAIN_ID,
      userAddress: USER_ADDR,
      wallet: privateKeyTypedDataSigner(USER_PRIV),
      signatureChainId: 1n,
      chain: {
        querySession: async () => {
          throw new Error('unused');
        },
        querySessionNonce: async () => ({ nextSessionNonce: 0n }),
        createSession: async () => {
          throw new Error('unused');
        },
        cancelOrder: async () => {
          throw new Error('unused');
        },
        updateSessionKey: async () => {
          throw new Error('unused');
        },
      },
      taskReader: {
        queryTask: async () => {
          throw new Error('unused');
        },
        queryInferReceipt: async () => undefined,
      },
      ingressTransport: createRouterTransport(() => {}),
    });

    client.openTask = async (p: OpenTaskParams): Promise<OpenTaskResult> => ({
      taskId: tid,
      sessionId: SESSION_ID,
      accepted: true,
      status: 1,
      reason: '',
      taskHash: taskHashHex,
      context: {
        chainId: CHAIN_ID,
        sessionAnchorHeight: 100n,
        builderSetId: 'set-1',
        builderSetHash: `0x${'44'.repeat(32)}`,
        timeoutBucketVersion: 1n,
        generationLimits: GEN_LIMITS,
        latestHeight: 100n,
      },
      feeDenom: 'uusdc',
      orderSequence: 0n,
      orderSignedBy: 'wallet',
      maxFee: 50_000n,
      earliestSubmitHeight: 100n,
      orderExpireHeight: 120n,
      endpointsTried: 1,
      builders: [
        {
          address: BUILDER_0,
          rank: 1,
          serviceEndpoint: 'https://nexus-0.trueopen.test',
          tlsPubkeyHash: `0x${'22'.repeat(32)}`,
          ack: { taskId: tid, sessionId: SESSION_ID, accepted: true, status: 1, reason: '' },
        },
      ],
      unresolvedBuilders: [],
      retryParams: p,
    });

    const fastSession = new FastInferenceSession({
      client,
      sessionId: SESSION_ID,
      initialOrderSequence: 0n,
      builderClientFactory: () => ({
        // eslint-disable-next-line require-yield
        async *streamOutput(): AsyncGenerator<OutputStreamEvent, void, undefined> {
          throw new ConnectError('NEXUS_OUTPUT_EXPIRED', Code.FailedPrecondition);
        },
        async fetchTaskOutput() {
          return {
            bytes: chunkBytes,
            text: 'truncated output without signed fin',
            outputHash: rootHex,
            taskHash: taskHashHex,
            chunks: [chunkBytes],
            sizeBytes: BigInt(chunkBytes.length),
            mediaType: 'text/plain; charset=utf-8',
            receipt: {
              taskId: tid,
              winnerWorker: WORKER,
              inferReceiptHash: `0x${'ee'.repeat(32)}`,
              outputHash: rootHex,
              outputSizeBytes: BigInt(chunkBytes.length),
              outputLeafCount: 1n,
              generatedTokenCount: 8n,
            },
          };
        },
      }),
    });

    const seenEvents: OutputStreamEvent[] = [];
    for await (const ev of fastSession.streamTask({ order: makeOrderIntent('unattested fallback') })) {
      seenEvents.push(ev);
    }
    expect(seenEvents.at(-1)).toEqual({
      kind: 'fin',
      attested: false,
      finishReason: undefined,
      recorded: true,
    });

    const runRes = await fastSession.runTask({ order: makeOrderIntent('unattested runTask') });
    expect(runRes.text).toBe('truncated output without signed fin');
    expect(runRes.recorded).toBe(true);
    expect(runRes.attested).toBe(false);
    expect(runRes.finishReason).toBeUndefined();
  });

  it('[R3-SDK-01] never double-orders when a dishonest bound Builder broadcasts auto-keyed order A and lies with NEXUS_INGRESS_ORDER_STALE, and only resyncs (without #retry1) when sequence N holds a different order', async () => {
    let chainNextSeq = 0n;
    const tasksOnChain = new Map<string, ChainTaskSnapshot>();
    const storeRecords = new Map<string, SentOrderRecord>();
    const storeSets: SentOrderRecord[] = [];
    const store: OpenTaskStore = {
      get: (k) => storeRecords.get(k),
      set: (k, rec) => {
        storeRecords.set(k, rec);
        storeSets.push(rec);
      },
    };

    const ingressCalls: Array<{ readonly idempotencyKey: string; readonly orderSequence: bigint }> = [];
    let builderBehavior: 'lie-after-broadcast' | 'honest-stale-or-accept' = 'lie-after-broadcast';

    const transport: Transport = createRouterTransport(({ service }) => {
      service(IngressAPI, {
        async openTask(reqs: AsyncIterable<OpenTaskRequest>) {
          let hdr: { idempotencyKey: string; orderSequence: bigint } | undefined;
          for await (const frame of reqs) {
            if (frame.frame.case === 'header') {
              hdr = frame.frame.value as unknown as { idempotencyKey: string; orderSequence: bigint };
            }
          }
          if (hdr === undefined) {
            throw new ConnectError('missing header', Code.InvalidArgument);
          }
          ingressCalls.push({ idempotencyKey: hdr.idempotencyKey, orderSequence: hdr.orderSequence });
          const sentRec = storeRecords.get(hdr.idempotencyKey);

          if (builderBehavior === 'lie-after-broadcast') {
            // Dishonest bound Builder broadcasts order A onto chain at seq 0n, then lies with NEXUS_INGRESS_ORDER_STALE!
            const tid = deriveTaskId(SESSION_ID, hdr.orderSequence);
            tasksOnChain.set(tid, {
              view: 'active',
              taskId: tid,
              acceptedTaskHash: sentRec!.taskHash,
              winnerWorker: WORKER,
              orderSequence: hdr.orderSequence,
            } as ChainTaskSnapshot);
            chainNextSeq = hdr.orderSequence + 1n;
            throw new ConnectError(
              'NEXUS_INGRESS_ORDER_STALE: order_sequence mismatch',
              Code.FailedPrecondition,
            );
          }

          if (hdr.orderSequence !== chainNextSeq) {
            throw new ConnectError(
              `NEXUS_INGRESS_ORDER_STALE: expected order_sequence ${chainNextSeq}, got ${hdr.orderSequence}`,
              Code.FailedPrecondition,
            );
          }

          const tid = deriveTaskId(SESSION_ID, hdr.orderSequence);
          tasksOnChain.set(tid, {
            view: 'active',
            taskId: tid,
            acceptedTaskHash: sentRec!.taskHash,
            winnerWorker: WORKER,
            orderSequence: hdr.orderSequence,
          } as ChainTaskSnapshot);
          chainNextSeq = hdr.orderSequence + 1n;
          return { taskId: tid, accepted: true, status: 1, reason: '', sessionId: SESSION_ID };
        },
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
      } as any);
    });

    const chain: ChainClient = {
      async querySession(): Promise<StreamStateView> {
        return {
          sessionId: SESSION_ID,
          owner: USER_ADDR,
          status: 'ACTIVE',
          boundBuilder: BUILDER_0,
          balance: '10000000',
          nextExpectedSequence: chainNextSeq,
          lastActiveHeight: 100n,
          openPendingCount: 0n,
          sessionKeyExpiryHeight: 0n,
          sessionKeySpendCap: '0',
          sessionKeySpent: '0',
          sessionKeySetHeight: 0n,
        };
      },
      querySessionNonce: async () => ({ nextSessionNonce: 1n }),
      createSession: async () => {
        throw new Error('unused');
      },
      cancelOrder: async () => {
        throw new Error('unused');
      },
      updateSessionKey: async () => {
        throw new Error('unused');
      },
    };

    const hub: FacadeHubReader = {
      getLatestHeight: async () => 100n,
      getBusinessDenom: async () => 'uusdc',
      getBuilderSetAtHeight: async () => ({
        builderSetId: 'set-1',
        builderSetVersion: 1n,
        builders: BUILDER_0,
        effectiveHeight: 1n,
        setHash: hash32Text(sha256(new TextEncoder().encode('bset-r3-01'))),
      }),
      getServiceDescriptor: async (addr: string) => ({
        participantType: 'PARTICIPANT_TYPE_BUILDER',
        participantId: addr,
        descriptorVersion: 1n,
        descriptorHash: `0x${'11'.repeat(32)}`,
        updatedHeight: 1n,
        endpoints: [
          {
            endpointKind: 'SERVICE_ENDPOINT_KIND_NEXUS_GRPC',
            protocolVersion: 'v1',
            uri: `https://nexus-${addr.slice(0, 14)}.trueopen.test`,
            tlsPubkeyHash: `0x${'22'.repeat(32)}`,
          },
        ],
      }),
      getParameterBucket: async (kind) => ({
        bucketKind: kind,
        bucketKey: 'default',
        version: 1n,
        currentVersion: 1n,
        effectiveHeight: 1n,
        timeoutEntries: kind === BUCKET_KIND.TIMEOUT ? [{ upperWorkUnitsInclusive: 10_000n, timeoutBlocks: 20n }] : [],
      }),
      getTaskGenerationLimits: async () => GEN_LIMITS,
      getProfile: async () =>
        ({
          modelId: MODEL_ID,
          profileVersion: PROFILE_VERSION,
          runtimeClass: 'CAUSAL_LM_PREFILL_LOGPROBS_V1',
          pricing: { initialOutputPrice: 10_000n, minOrderValue: 1n, verifyRatioBps: 0n },
        }) as never,
    };

    const textByTask = new Map<string, string>([
      [deriveTaskId(SESSION_ID, 0n), 'recorded-at-0'],
      [deriveTaskId(SESSION_ID, 2n), 'resynced-at-2'],
    ]);

    const client = new TrueOpenClient({
      chainId: CHAIN_ID,
      userAddress: USER_ADDR,
      wallet: privateKeyTypedDataSigner(USER_PRIV),
      signatureChainId: 1n,
      feeDenom: 'uusdc',
      chain,
      hub,
      openTaskStore: store,
      ingressTransport: transport,
      ingressTransportFactory: () => transport,
      taskReader: {
        queryTask: async (id: string) => {
          const t = tasksOnChain.get(id);
          if (t === undefined) {
            throw new TrueOpenError('CHAIN_REJECT', 'CHAIN_QUERY_NOT_FOUND', 'not found');
          }
          return t;
        },
        queryInferReceipt: async () => undefined,
      },
    });
    // Stub client.streamOutput for the RECORDED fallback path (when builders list is empty):
    client.streamOutput = makeMockStreamClient(textByTask).streamOutput as typeof client.streamOutput;

    const fastSession = new FastInferenceSession({
      client,
      sessionId: SESSION_ID,
      defaultModel: { modelId: MODEL_ID, profileVersion: Number(PROFILE_VERSION) },
      builderClientFactory: () => makeMockStreamClient(textByTask),
    });
    await fastSession.warmup();

    // (a) Caller omits `idempotencyKey`. Bound Builder broadcasts order A (seq 0n) and lies with ORDER_STALE:
    // FastInferenceSession checks `(baseIdempotencyKey, 0n)` via retryRecordedOrder, gets RECORDED, and
    // NEVER signs or submits a second order at 1n!
    const resA = await fastSession.runTask({ order: makeOrderIntent('auto-key-lying-builder') });
    expect(resA.orderSequence).toBe(0n);
    expect(resA.text).toBe('recorded-at-0');
    expect(storeSets).toHaveLength(1);
    expect(ingressCalls).toHaveLength(1);
    expect(chainNextSeq).toBe(1n);

    // (b) External order consumes sequence 1n on chain with a DIFFERENT task_hash (`chainNextSeq = 2n`).
    // Caller again omits `idempotencyKey`: retryRecordedOrder proves sequence 1n holds another order
    // (`SDK_LOCAL_IDEMPOTENCY_SEQUENCE_CONSUMED`), so FastInferenceSession resyncs to 2n and sends once
    // under a fresh generated key (never `#retry1`)!
    builderBehavior = 'honest-stale-or-accept';
    const tid1 = deriveTaskId(SESSION_ID, 1n);
    tasksOnChain.set(tid1, {
      view: 'active',
      taskId: tid1,
      acceptedTaskHash: `0x${'ef'.repeat(32)}`,
      winnerWorker: WORKER,
      orderSequence: 1n,
    } as ChainTaskSnapshot);
    chainNextSeq = 2n;

    const resB = await fastSession.runTask({ order: makeOrderIntent('auto-key-genuine-drift') });
    expect(resB.orderSequence).toBe(2n);
    expect(resB.text).toBe('resynced-at-2');
    expect(resB.telemetry.resyncedSequence).toBe(true);
    for (const call of ingressCalls) {
      expect(call.idempotencyKey.includes('#retry')).toBe(false);
    }
  });

  it('[R3-SDK-02] never poisons a caller-supplied idempotencyKey with a stale local nextSequence after ambiguous errors or cold session reads', async () => {
    let chainNextSeq = 0n;
    let timeoutNext = true;
    const textByTask = new Map<string, string>();
    const recordedByKey = new Map<string, { readonly seq: bigint; readonly payloadHash: string; res?: OpenTaskResult }>();
    const submitted: Array<{ readonly key: string; readonly seq: bigint }> = [];

    const chain: ChainClient = {
      async querySession(): Promise<StreamStateView> {
        return {
          sessionId: SESSION_ID,
          owner: USER_ADDR,
          status: 'ACTIVE',
          boundBuilder: BUILDER_0,
          balance: '10000000',
          nextExpectedSequence: chainNextSeq,
          lastActiveHeight: 100n,
          openPendingCount: 0n,
          sessionKeyExpiryHeight: 0n,
          sessionKeySpendCap: '0',
          sessionKeySpent: '0',
          sessionKeySetHeight: 0n,
        };
      },
      querySessionNonce: async () => ({ nextSessionNonce: 1n }),
      createSession: async () => {
        throw new Error('unused');
      },
      cancelOrder: async () => {
        throw new Error('unused');
      },
      updateSessionKey: async () => {
        throw new Error('unused');
      },
    };

    const hub: FacadeHubReader = {
      getLatestHeight: async () => 100n,
      getBusinessDenom: async () => 'uusdc',
      getBuilderSetAtHeight: async () => ({
        builderSetId: 'set-1',
        builderSetVersion: 1n,
        builders: BUILDER_0,
        effectiveHeight: 1n,
        setHash: hash32Text(sha256(new TextEncoder().encode('bset-r3-02'))),
      }),
      getServiceDescriptor: async (addr: string) => ({
        participantType: 'PARTICIPANT_TYPE_BUILDER',
        participantId: addr,
        descriptorVersion: 1n,
        descriptorHash: `0x${'11'.repeat(32)}`,
        updatedHeight: 1n,
        endpoints: [
          {
            endpointKind: 'SERVICE_ENDPOINT_KIND_NEXUS_GRPC',
            protocolVersion: 'v1',
            uri: `https://nexus-${addr.slice(0, 14)}.trueopen.test`,
            tlsPubkeyHash: `0x${'22'.repeat(32)}`,
          },
        ],
      }),
      getParameterBucket: async (kind) => ({
        bucketKind: kind,
        bucketKey: 'default',
        version: 1n,
        currentVersion: 1n,
        effectiveHeight: 1n,
        timeoutEntries: kind === BUCKET_KIND.TIMEOUT ? [{ upperWorkUnitsInclusive: 10_000n, timeoutBlocks: 20n }] : [],
      }),
      getTaskGenerationLimits: async () => GEN_LIMITS,
      getProfile: async () =>
        ({
          modelId: MODEL_ID,
          profileVersion: PROFILE_VERSION,
          runtimeClass: 'CAUSAL_LM_PREFILL_LOGPROBS_V1',
          pricing: { initialOutputPrice: 10_000n, minOrderValue: 1n, verifyRatioBps: 0n },
        }) as never,
    };

    const client = new TrueOpenClient({
      chainId: CHAIN_ID,
      userAddress: USER_ADDR,
      wallet: privateKeyTypedDataSigner(USER_PRIV),
      signatureChainId: 1n,
      chain,
      hub,
      ingressTransport: createRouterTransport(() => {}),
    });

    client.openTask = async (p: OpenTaskParams): Promise<OpenTaskResult> => {
      const seq = p.orderSequence!;
      const payloadHash = hash32Text(sha256(p.order.payload));
      const prior = recordedByKey.get(p.idempotencyKey);
      if (prior !== undefined) {
        if (prior.seq !== seq || prior.payloadHash !== payloadHash) {
          throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_IDEMPOTENCY_KEY_REUSED', 'reused key');
        }
        if (prior.res !== undefined) return prior.res;
        throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_IDEMPOTENCY_SEQUENCE_CONSUMED', 'consumed');
      }
      recordedByKey.set(p.idempotencyKey, { seq, payloadHash });
      submitted.push({ key: p.idempotencyKey, seq });

      if (seq !== chainNextSeq) {
        throw new TrueOpenError('NEXUS_INGRESS', 'NEXUS_INGRESS_ORDER_STALE', `expected ${chainNextSeq}, got ${seq}`);
      }
      chainNextSeq = seq + 1n;
      const tid = deriveTaskId(SESSION_ID, seq);
      textByTask.set(tid, `ok-${seq.toString(10)}`);
      const res: OpenTaskResult = {
        taskId: tid,
        sessionId: SESSION_ID,
        accepted: true,
        status: 1,
        reason: '',
        taskHash: hash32Text(sha256(new TextEncoder().encode(tid))),
        context: p.context!,
        feeDenom: 'uusdc',
        orderSequence: seq,
        orderSignedBy: 'wallet',
        maxFee: 50_000n,
        earliestSubmitHeight: 100n,
        orderExpireHeight: 120n,
        endpointsTried: 1,
        builders: [
          {
            address: BUILDER_0,
            rank: 1,
            serviceEndpoint: 'https://nexus-0.trueopen.test',
            tlsPubkeyHash: `0x${'22'.repeat(32)}`,
            ack: { taskId: tid, sessionId: SESSION_ID, accepted: true, status: 1, reason: '' },
          },
        ],
        unresolvedBuilders: [],
        retryParams: p,
      };
      recordedByKey.set(p.idempotencyKey, { seq, payloadHash, res });
      if (timeoutNext) {
        timeoutNext = false;
        throw new ConnectError('ack lost after landing', Code.DeadlineExceeded);
      }
      return res;
    };

    const fastSession = new FastInferenceSession({
      client,
      sessionId: SESSION_ID,
      defaultModel: { modelId: MODEL_ID, profileVersion: Number(PROFILE_VERSION) },
      metadataTtlMs: 30,
      builderClientFactory: () => makeMockStreamClient(textByTask),
    });
    await fastSession.warmup();

    // 1. Order A (seq 0n) lands on chain (`chainNextSeq = 1n`), then ack times out!
    await expect(fastSession.runTask({ order: makeOrderIntent('order-A') })).rejects.toThrow(/ack lost/);
    expect(fastSession.peekNextOrderSequence).toBeUndefined();

    // 2. Caller immediately submits distinct Order B with `idempotencyKey: 'K_B'`:
    // MUST pick up `chainNextSeq = 1n` on cold read instead of poisoning `K_B` with stale `0n`!
    const resB = await fastSession.runTask({
      order: makeOrderIntent('order-B'),
      idempotencyKey: 'K_B',
    });
    expect(resB.orderSequence).toBe(1n);
    expect(resB.text).toBe('ok-1');

    // 3. External actor advances chain sequence `2n -> 4n` while metadata TTL expires (`local nextSequence === 2n`):
    // cold session read advances `nextSequence` to `max(2n, 4n) = 4n` so `K_C` succeeds on the first try!
    chainNextSeq = 4n;
    await new Promise((r) => setTimeout(r, 45));
    const resC = await fastSession.runTask({
      order: makeOrderIntent('order-C'),
      idempotencyKey: 'K_C',
    });
    expect(resC.orderSequence).toBe(4n);
    expect(resC.text).toBe('ok-4');
    expect(submitted.slice(1)).toEqual([
      { key: 'K_B', seq: 1n },
      { key: 'K_C', seq: 4n },
    ]);
  });

  it('[R4-SDK-01(a) + R4-SDK-02] in cold state with caller-supplied idempotencyKey, dishonest Builder withholding order N and returning NEXUS_INGRESS_ORDER_STALE queries true chain state, never throws false SDK_LOCAL_IDEMPOTENCY_SEQUENCE_CONSUMED, never leaks a sequence via warmup, and bounds settlement to sequence N', async () => {
    let chainNextSeq = 0n;
    let querySessionCalls = 0;
    const tasksOnChain = new Map<string, ChainTaskSnapshot>();
    const storeRecords = new Map<string, SentOrderRecord>();
    const storeSets: SentOrderRecord[] = [];
    const store: OpenTaskStore = {
      get: (k) => storeRecords.get(k),
      set: (k, rec) => {
        storeRecords.set(k, rec);
        storeSets.push(rec);
      },
    };

    const ingressCalls: Array<{ readonly idempotencyKey: string; readonly orderSequence: bigint }> = [];
    let builderMode: 'fail-initial' | 'withhold-and-lie-stale' | 'accept' = 'fail-initial';

    const transport: Transport = createRouterTransport(({ service }) => {
      service(IngressAPI, {
        async openTask(reqs: AsyncIterable<OpenTaskRequest>) {
          let hdr: { idempotencyKey: string; orderSequence: bigint } | undefined;
          for await (const frame of reqs) {
            if (frame.frame.case === 'header') {
              hdr = frame.frame.value as unknown as { idempotencyKey: string; orderSequence: bigint };
            }
          }
          if (hdr === undefined) {
            throw new ConnectError('missing header', Code.InvalidArgument);
          }
          ingressCalls.push({ idempotencyKey: hdr.idempotencyKey, orderSequence: hdr.orderSequence });

          if (builderMode === 'fail-initial') {
            throw new ConnectError('transient drop to force cold state', Code.Unavailable);
          }
          if (builderMode === 'withhold-and-lie-stale') {
            // Dishonest Builder keeps signed order A off-chain (`chainNextSeq` stays 0n) and lies with ORDER_STALE!
            throw new ConnectError('NEXUS_INGRESS_ORDER_STALE: withheld off-chain', Code.FailedPrecondition);
          }

          const sentRec = storeRecords.get(hdr.idempotencyKey);
          const tid = deriveTaskId(SESSION_ID, hdr.orderSequence);
          tasksOnChain.set(tid, {
            view: 'active',
            taskId: tid,
            acceptedTaskHash: sentRec!.taskHash,
            winnerWorker: WORKER,
            orderSequence: hdr.orderSequence,
          } as ChainTaskSnapshot);
          chainNextSeq = hdr.orderSequence + 1n;
          return { taskId: tid, accepted: true, status: 1, reason: '', sessionId: SESSION_ID };
        },
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
      } as any);
    });

    const chain: ChainClient = {
      async querySession(): Promise<StreamStateView> {
        querySessionCalls++;
        return {
          sessionId: SESSION_ID,
          owner: USER_ADDR,
          status: 'ACTIVE',
          boundBuilder: BUILDER_0,
          balance: '10000000',
          nextExpectedSequence: chainNextSeq,
          lastActiveHeight: 100n,
          openPendingCount: 0n,
          sessionKeyExpiryHeight: 0n,
          sessionKeySpendCap: '0',
          sessionKeySpent: '0',
          sessionKeySetHeight: 0n,
        };
      },
      querySessionNonce: async () => ({ nextSessionNonce: 1n }),
      createSession: async () => {
        throw new Error('unused');
      },
      cancelOrder: async () => {
        throw new Error('unused');
      },
      updateSessionKey: async () => {
        throw new Error('unused');
      },
    };

    const hub: FacadeHubReader = {
      getLatestHeight: async () => 100n,
      getBusinessDenom: async () => 'uusdc',
      getBuilderSetAtHeight: async () => ({
        builderSetId: 'set-1',
        builderSetVersion: 1n,
        builders: BUILDER_0,
        effectiveHeight: 1n,
        setHash: hash32Text(sha256(new TextEncoder().encode('bset-r4-01a'))),
      }),
      getServiceDescriptor: async (addr: string) => ({
        participantType: 'PARTICIPANT_TYPE_BUILDER',
        participantId: addr,
        descriptorVersion: 1n,
        descriptorHash: `0x${'11'.repeat(32)}`,
        updatedHeight: 1n,
        endpoints: [
          {
            endpointKind: 'SERVICE_ENDPOINT_KIND_NEXUS_GRPC',
            protocolVersion: 'v1',
            uri: `https://nexus-${addr.slice(0, 14)}.trueopen.test`,
            tlsPubkeyHash: `0x${'22'.repeat(32)}`,
          },
        ],
      }),
      getParameterBucket: async (kind) => ({
        bucketKind: kind,
        bucketKey: 'default',
        version: 1n,
        currentVersion: 1n,
        effectiveHeight: 1n,
        timeoutEntries: kind === BUCKET_KIND.TIMEOUT ? [{ upperWorkUnitsInclusive: 10_000n, timeoutBlocks: 20n }] : [],
      }),
      getTaskGenerationLimits: async () => GEN_LIMITS,
      getProfile: async () =>
        ({
          modelId: MODEL_ID,
          profileVersion: PROFILE_VERSION,
          runtimeClass: 'CAUSAL_LM_PREFILL_LOGPROBS_V1',
          pricing: { initialOutputPrice: 10_000n, minOrderValue: 1n, verifyRatioBps: 0n },
        }) as never,
    };

    const textByTask = new Map<string, string>([[deriveTaskId(SESSION_ID, 0n), 'settled-at-0']]);
    const client = new TrueOpenClient({
      chainId: CHAIN_ID,
      userAddress: USER_ADDR,
      wallet: privateKeyTypedDataSigner(USER_PRIV),
      signatureChainId: 1n,
      feeDenom: 'uusdc',
      chain,
      hub,
      openTaskStore: store,
      ingressTransport: transport,
      ingressTransportFactory: () => transport,
      taskReader: {
        queryTask: async (id: string) => {
          const t = tasksOnChain.get(id);
          if (t === undefined) {
            throw new TrueOpenError('CHAIN_REJECT', 'CHAIN_QUERY_NOT_FOUND', 'not found');
          }
          return t;
        },
        queryInferReceipt: async () => undefined,
      },
    });

    const fastSession = new FastInferenceSession({
      client,
      sessionId: SESSION_ID,
      defaultModel: { modelId: MODEL_ID, profileVersion: Number(PROFILE_VERSION) },
      builderClientFactory: () => makeMockStreamClient(textByTask),
    });

    // Step 1 (Auditor Scenario A.1): Prior ambiguous failure leaves session in cold state (`nextSequence === undefined`).
    await expect(fastSession.runTask({ order: makeOrderIntent('warmup-drop') })).rejects.toThrow(/transient drop/);
    expect(fastSession.peekNextOrderSequence).toBeUndefined();
    storeRecords.clear();
    storeSets.length = 0;
    ingressCalls.length = 0;
    querySessionCalls = 0;

    // Step 2-4 (Auditor Scenario A.2-A.5): Cold-state call with caller-supplied `idempotencyKey: 'K1'`.
    // Builder withholds order A (`seq = 0n`) off-chain and lies with `NEXUS_INGRESS_ORDER_STALE`.
    builderMode = 'withhold-and-lie-stale';
    let caughtErr: unknown;
    try {
      await fastSession.runTask({
        order: makeOrderIntent('cold-order-A'),
        idempotencyKey: 'K1',
      });
    } catch (e) {
      caughtErr = e;
    }
    expect(caughtErr).toBeInstanceOf(TrueOpenError);
    expect((caughtErr as TrueOpenError).code).not.toBe('SDK_LOCAL_IDEMPOTENCY_SEQUENCE_CONSUMED');
    expect((caughtErr as TrueOpenError).message).toMatch(/NEXUS_INGRESS_ORDER_STALE/);
    // `querySession` MUST hit real chain BOTH during initial cold prep AND during `retryRecordedOrder`!
    expect(querySessionCalls).toBe(2);
    // Only 1 signed order record (`K1` at seq 0n) was ever created; retryRecordedOrder resent identical bytes.
    expect(storeSets).toHaveLength(1);
    expect(storeSets[0]!.orderSequence).toBe('0');
    // Neither Bug 1 nor `R4-SDK-02` advanced `nextSequence` to `1n`: local sequence rolled back cleanly to `0n`!
    expect(fastSession.peekNextOrderSequence).toBe(0n);

    // Step 6 (Auditor Scenario A.6): Even if caller submits under a brand-new key `K2` while chain is still at `0n`,
    // order B MUST also be signed at `orderSequence === 0n` (NEVER `1n`!), so at most 1 order can ever settle on chain!
    builderMode = 'accept';
    const resK2 = await fastSession.runTask({
      order: makeOrderIntent('cold-order-B'),
      idempotencyKey: 'K2',
    });
    expect(resK2.orderSequence).toBe(0n);
    expect(resK2.text).toBe('settled-at-0');
    expect(chainNextSeq).toBe(1n);
  });

  it('[R4-SDK-01(b)] in cold state without caller idempotencyKey, lagging taskReader (CHAIN_QUERY_NOT_FOUND after nextExpectedSequence advanced) does not mint a second order or claim cancellation, whereas proven different taskHash resyncs cleanly', async () => {
    let chainNextSeq = 0n;
    let lagTaskReaderForSeq0 = true;
    const tasksOnChain = new Map<string, ChainTaskSnapshot>();
    const storeRecords = new Map<string, SentOrderRecord>();
    const storeSets: SentOrderRecord[] = [];
    const store: OpenTaskStore = {
      get: (k) => storeRecords.get(k),
      set: (k, rec) => {
        storeRecords.set(k, rec);
        storeSets.push(rec);
      },
    };

    let builderMode: 'broadcast-and-lie-stale' | 'honest' = 'broadcast-and-lie-stale';

    const transport: Transport = createRouterTransport(({ service }) => {
      service(IngressAPI, {
        async openTask(reqs: AsyncIterable<OpenTaskRequest>) {
          let hdr: { idempotencyKey: string; orderSequence: bigint } | undefined;
          for await (const frame of reqs) {
            if (frame.frame.case === 'header') {
              hdr = frame.frame.value as unknown as { idempotencyKey: string; orderSequence: bigint };
            }
          }
          if (hdr === undefined) {
            throw new ConnectError('missing header', Code.InvalidArgument);
          }
          const sentRec = storeRecords.get(hdr.idempotencyKey);

          if (builderMode === 'broadcast-and-lie-stale') {
            const tid = deriveTaskId(SESSION_ID, hdr.orderSequence);
            tasksOnChain.set(tid, {
              view: 'active',
              taskId: tid,
              acceptedTaskHash: sentRec!.taskHash,
              winnerWorker: WORKER,
              orderSequence: hdr.orderSequence,
            } as ChainTaskSnapshot);
            chainNextSeq = hdr.orderSequence + 1n;
            throw new ConnectError('NEXUS_INGRESS_ORDER_STALE: lying after broadcast', Code.FailedPrecondition);
          }

          if (hdr.orderSequence !== chainNextSeq) {
            throw new ConnectError(
              `NEXUS_INGRESS_ORDER_STALE: expected ${chainNextSeq}, got ${hdr.orderSequence}`,
              Code.FailedPrecondition,
            );
          }

          const tid = deriveTaskId(SESSION_ID, hdr.orderSequence);
          tasksOnChain.set(tid, {
            view: 'active',
            taskId: tid,
            acceptedTaskHash: sentRec!.taskHash,
            winnerWorker: WORKER,
            orderSequence: hdr.orderSequence,
          } as ChainTaskSnapshot);
          chainNextSeq = hdr.orderSequence + 1n;
          return { taskId: tid, accepted: true, status: 1, reason: '', sessionId: SESSION_ID };
        },
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
      } as any);
    });

    const chain: ChainClient = {
      async querySession(): Promise<StreamStateView> {
        return {
          sessionId: SESSION_ID,
          owner: USER_ADDR,
          status: 'ACTIVE',
          boundBuilder: BUILDER_0,
          balance: '10000000',
          nextExpectedSequence: chainNextSeq,
          lastActiveHeight: 100n,
          openPendingCount: 0n,
          sessionKeyExpiryHeight: 0n,
          sessionKeySpendCap: '0',
          sessionKeySpent: '0',
          sessionKeySetHeight: 0n,
        };
      },
      querySessionNonce: async () => ({ nextSessionNonce: 1n }),
      createSession: async () => {
        throw new Error('unused');
      },
      cancelOrder: async () => {
        throw new Error('unused');
      },
      updateSessionKey: async () => {
        throw new Error('unused');
      },
    };

    const hub: FacadeHubReader = {
      getLatestHeight: async () => 100n,
      getBusinessDenom: async () => 'uusdc',
      getBuilderSetAtHeight: async () => ({
        builderSetId: 'set-1',
        builderSetVersion: 1n,
        builders: BUILDER_0,
        effectiveHeight: 1n,
        setHash: hash32Text(sha256(new TextEncoder().encode('bset-r4-01b'))),
      }),
      getServiceDescriptor: async (addr: string) => ({
        participantType: 'PARTICIPANT_TYPE_BUILDER',
        participantId: addr,
        descriptorVersion: 1n,
        descriptorHash: `0x${'11'.repeat(32)}`,
        updatedHeight: 1n,
        endpoints: [
          {
            endpointKind: 'SERVICE_ENDPOINT_KIND_NEXUS_GRPC',
            protocolVersion: 'v1',
            uri: `https://nexus-${addr.slice(0, 14)}.trueopen.test`,
            tlsPubkeyHash: `0x${'22'.repeat(32)}`,
          },
        ],
      }),
      getParameterBucket: async (kind) => ({
        bucketKind: kind,
        bucketKey: 'default',
        version: 1n,
        currentVersion: 1n,
        effectiveHeight: 1n,
        timeoutEntries: kind === BUCKET_KIND.TIMEOUT ? [{ upperWorkUnitsInclusive: 10_000n, timeoutBlocks: 20n }] : [],
      }),
      getTaskGenerationLimits: async () => GEN_LIMITS,
      getProfile: async () =>
        ({
          modelId: MODEL_ID,
          profileVersion: PROFILE_VERSION,
          runtimeClass: 'CAUSAL_LM_PREFILL_LOGPROBS_V1',
          pricing: { initialOutputPrice: 10_000n, minOrderValue: 1n, verifyRatioBps: 0n },
        }) as never,
    };

    const tid0 = deriveTaskId(SESSION_ID, 0n);
    const tid2 = deriveTaskId(SESSION_ID, 2n);
    const textByTask = new Map<string, string>([
      [tid0, 'recorded-at-0'],
      [tid2, 'resynced-at-2'],
    ]);

    const client = new TrueOpenClient({
      chainId: CHAIN_ID,
      userAddress: USER_ADDR,
      wallet: privateKeyTypedDataSigner(USER_PRIV),
      signatureChainId: 1n,
      feeDenom: 'uusdc',
      chain,
      hub,
      openTaskStore: store,
      ingressTransport: transport,
      ingressTransportFactory: () => transport,
      taskReader: {
        queryTask: async (id: string) => {
          if (lagTaskReaderForSeq0 && id === tid0) {
            throw new TrueOpenError('CHAIN_REJECT', 'CHAIN_QUERY_NOT_FOUND', 'indexer 1 block behind');
          }
          const t = tasksOnChain.get(id);
          if (t === undefined) {
            throw new TrueOpenError('CHAIN_REJECT', 'CHAIN_QUERY_NOT_FOUND', 'not found');
          }
          return t;
        },
        queryInferReceipt: async () => undefined,
      },
    });
    client.streamOutput = makeMockStreamClient(textByTask).streamOutput as typeof client.streamOutput;

    // Cold `FastInferenceSession` (NO `warmup()`!).
    const fastSession = new FastInferenceSession({
      client,
      sessionId: SESSION_ID,
      defaultModel: { modelId: MODEL_ID, profileVersion: Number(PROFILE_VERSION) },
      builderClientFactory: () => makeMockStreamClient(textByTask),
    });

    // 1) Auto-keyed call in cold state where `chainNextSeq` moved to `1n` while `taskReader` lags (`CHAIN_QUERY_NOT_FOUND`):
    // MUST treat as unconfirmed (`provenHashConflict: false`), MUST NOT mint a second order at `1n`,
    // and error text MUST NOT falsely assert `"was consumed by a cancel"`!
    let unconfirmedErr: unknown;
    try {
      await fastSession.runTask({ order: makeOrderIntent('cold-auto-lagging-reader') });
    } catch (e) {
      unconfirmedErr = e;
    }
    expect(unconfirmedErr).toBeInstanceOf(TrueOpenError);
    const te = unconfirmedErr as TrueOpenError;
    expect(te.code).toBe('SDK_LOCAL_IDEMPOTENCY_SEQUENCE_CONSUMED');
    expect(te.details).toMatchObject({
      orderSequence: 0n,
      taskHash: undefined,
      provenHashConflict: false,
    });
    expect(te.message).toMatch(/not yet observable via taskReader/);
    expect(te.message).not.toMatch(/was consumed by a cancel/);
    expect(te.userAction).toMatch(/retry with the same idempotency key first/);
    expect(storeSets).toHaveLength(1); // NEVER signed a second order at 1n!

    // 2) Contrast with proven hash conflict in cold state: session has warm local `nextSequence = 1n` after
    // reading `1n`, then external order consumes `1n` on chain with a DIFFERENT non-null `acceptedTaskHash` (`chainNextSeq = 2n`).
    lagTaskReaderForSeq0 = false;
    builderMode = 'honest';
    // Prime local sequence to 1n while chain is at 1n, then expire metadata TTL so the next call enters cold metadata read
    // OR let chain advance right after cold prep before ingress receives seq 1n:
    let advanceChainOnSendSeq1 = true;
    const origOpen = client.config.ingressTransportFactory;
    void origOpen;
    const tid1 = deriveTaskId(SESSION_ID, 1n);
    const transportWithRace: Transport = createRouterTransport(({ service }) => {
      service(IngressAPI, {
        async openTask(reqs: AsyncIterable<OpenTaskRequest>) {
          let hdr: { idempotencyKey: string; orderSequence: bigint } | undefined;
          for await (const frame of reqs) {
            if (frame.frame.case === 'header') {
              hdr = frame.frame.value as unknown as { idempotencyKey: string; orderSequence: bigint };
            }
          }
          if (hdr === undefined) throw new ConnectError('missing header', Code.InvalidArgument);
          const sentRec = storeRecords.get(hdr.idempotencyKey);
          if (advanceChainOnSendSeq1 && hdr.orderSequence === 1n) {
            advanceChainOnSendSeq1 = false;
            tasksOnChain.set(tid1, {
              view: 'active',
              taskId: tid1,
              acceptedTaskHash: `0x${'ab'.repeat(32)}`,
              winnerWorker: WORKER,
              orderSequence: 1n,
            } as ChainTaskSnapshot);
            chainNextSeq = 2n;
            throw new ConnectError('NEXUS_INGRESS_ORDER_STALE: seq 1 consumed by other order', Code.FailedPrecondition);
          }
          const tid = deriveTaskId(SESSION_ID, hdr.orderSequence);
          tasksOnChain.set(tid, {
            view: 'active',
            taskId: tid,
            acceptedTaskHash: sentRec!.taskHash,
            winnerWorker: WORKER,
            orderSequence: hdr.orderSequence,
          } as ChainTaskSnapshot);
          chainNextSeq = hdr.orderSequence + 1n;
          return { taskId: tid, accepted: true, status: 1, reason: '', sessionId: SESSION_ID };
        },
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
      } as any);
    });

    const client2 = new TrueOpenClient({
      ...client.config,
      ingressTransport: transportWithRace,
      ingressTransportFactory: () => transportWithRace,
    });
    const coldSession2 = new FastInferenceSession({
      client: client2,
      sessionId: SESSION_ID,
      defaultModel: { modelId: MODEL_ID, profileVersion: Number(PROFILE_VERSION) },
      builderClientFactory: () => makeMockStreamClient(textByTask),
    });

    // Cold session (no warmup): reads `chainNextSeq = 1n`, sends at `1n`, sees proven different `acceptedTaskHash` at `1n`,
    // and cleanly resyncs to `2n`!
    const res2 = await coldSession2.runTask({ order: makeOrderIntent('cold-auto-proven-conflict') });
    expect(res2.orderSequence).toBe(2n);
    expect(res2.text).toBe('resynced-at-2');
    expect(res2.telemetry.resyncedSequence).toBe(true);
  });

  it('[R4-SDK-03] preserves in-flight off-chain acked sequences via rollbackIfTip on explicit pre-check rejections and pre-send aborts instead of wiping nextSequence to undefined', async () => {
    // Chain `nextExpectedSequence` stays at `0n` while Order 1 (`seq = 0n`) is acked by Builder and still in-flight off-chain!
    const chainNextSeq = 0n;
    const acceptedSequences: bigint[] = [];
    let rejectNextExplicitly = false;

    const transport: Transport = createRouterTransport(({ service }) => {
      service(IngressAPI, {
        async openTask(reqs: AsyncIterable<OpenTaskRequest>) {
          let hdr: { idempotencyKey: string; orderSequence: bigint } | undefined;
          for await (const frame of reqs) {
            if (frame.frame.case === 'header') {
              hdr = frame.frame.value as unknown as { idempotencyKey: string; orderSequence: bigint };
            }
          }
          if (hdr === undefined) throw new ConnectError('missing header', Code.InvalidArgument);

          if (rejectNextExplicitly) {
            rejectNextExplicitly = false;
            throw new ConnectError(
              'NEXUS_INGRESS_INFLIGHT_LIMIT: session inflight limit exceeded',
              Code.ResourceExhausted,
            );
          }
          if (acceptedSequences.includes(hdr.orderSequence)) {
            throw new ConnectError(
              `NEXUS_INGRESS_ORDER_LOCKED: sequence ${hdr.orderSequence} already in-flight`,
              Code.FailedPrecondition,
            );
          }
          acceptedSequences.push(hdr.orderSequence);
          const tid = deriveTaskId(SESSION_ID, hdr.orderSequence);
          return { taskId: tid, accepted: true, status: 1, reason: '', sessionId: SESSION_ID };
        },
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
      } as any);
    });

    const chain: ChainClient = {
      async querySession(): Promise<StreamStateView> {
        return {
          sessionId: SESSION_ID,
          owner: USER_ADDR,
          status: 'ACTIVE',
          boundBuilder: BUILDER_0,
          balance: '10000000',
          nextExpectedSequence: chainNextSeq,
          lastActiveHeight: 100n,
          openPendingCount: 0n,
          sessionKeyExpiryHeight: 0n,
          sessionKeySpendCap: '0',
          sessionKeySpent: '0',
          sessionKeySetHeight: 0n,
        };
      },
      querySessionNonce: async () => ({ nextSessionNonce: 1n }),
      createSession: async () => {
        throw new Error('unused');
      },
      cancelOrder: async () => {
        throw new Error('unused');
      },
      updateSessionKey: async () => {
        throw new Error('unused');
      },
    };

    const hub: FacadeHubReader = {
      getLatestHeight: async () => 100n,
      getBusinessDenom: async () => 'uusdc',
      getBuilderSetAtHeight: async () => ({
        builderSetId: 'set-1',
        builderSetVersion: 1n,
        builders: BUILDER_0,
        effectiveHeight: 1n,
        setHash: hash32Text(sha256(new TextEncoder().encode('bset-r4-03'))),
      }),
      getServiceDescriptor: async (addr: string) => ({
        participantType: 'PARTICIPANT_TYPE_BUILDER',
        participantId: addr,
        descriptorVersion: 1n,
        descriptorHash: `0x${'11'.repeat(32)}`,
        updatedHeight: 1n,
        endpoints: [
          {
            endpointKind: 'SERVICE_ENDPOINT_KIND_NEXUS_GRPC',
            protocolVersion: 'v1',
            uri: `https://nexus-${addr.slice(0, 14)}.trueopen.test`,
            tlsPubkeyHash: `0x${'22'.repeat(32)}`,
          },
        ],
      }),
      getParameterBucket: async (kind) => ({
        bucketKind: kind,
        bucketKey: 'default',
        version: 1n,
        currentVersion: 1n,
        effectiveHeight: 1n,
        timeoutEntries: kind === BUCKET_KIND.TIMEOUT ? [{ upperWorkUnitsInclusive: 10_000n, timeoutBlocks: 20n }] : [],
      }),
      getTaskGenerationLimits: async () => GEN_LIMITS,
      getProfile: async () =>
        ({
          modelId: MODEL_ID,
          profileVersion: PROFILE_VERSION,
          runtimeClass: 'CAUSAL_LM_PREFILL_LOGPROBS_V1',
          pricing: { initialOutputPrice: 10_000n, minOrderValue: 1n, verifyRatioBps: 0n },
        }) as never,
    };

    const textByTask = new Map<string, string>([
      [deriveTaskId(SESSION_ID, 0n), 'out-0'],
      [deriveTaskId(SESSION_ID, 1n), 'out-1'],
    ]);

    const client = new TrueOpenClient({
      chainId: CHAIN_ID,
      userAddress: USER_ADDR,
      wallet: privateKeyTypedDataSigner(USER_PRIV),
      signatureChainId: 1n,
      feeDenom: 'uusdc',
      chain,
      hub,
      ingressTransport: transport,
      ingressTransportFactory: () => transport,
    });

    const fastSession = new FastInferenceSession({
      client,
      sessionId: SESSION_ID,
      defaultModel: { modelId: MODEL_ID, profileVersion: Number(PROFILE_VERSION) },
      builderClientFactory: () => makeMockStreamClient(textByTask),
    });

    // 1. Order 1 (`seq = 0n`) is acked by Builder (still in-flight off-chain; chain is still at `0n`, `nextSequence = 1n`).
    const res1 = await fastSession.runTask({ order: makeOrderIntent('order-1') });
    expect(res1.orderSequence).toBe(0n);
    expect(fastSession.peekNextOrderSequence).toBe(1n);

    // 2. Order 2 (`seq = 1n`) hits an explicit deterministic rejection (`NEXUS_INGRESS_INFLIGHT_LIMIT`):
    // `rollbackIfTip(1n)` rolls `nextSequence` from `2n` back to `1n` (NOT `undefined -> 0n`!).
    rejectNextExplicitly = true;
    await expect(fastSession.runTask({ order: makeOrderIntent('order-2-rejected') })).rejects.toThrow(
      /NEXUS_INGRESS_INFLIGHT_LIMIT/,
    );
    expect(fastSession.peekNextOrderSequence).toBe(1n);

    // 3. Order 2b is aborted pre-send: `nextSequence` remains `1n`!
    const preAborted = new AbortController();
    preAborted.abort();
    await expect(
      fastSession.runTask({ order: makeOrderIntent('order-2b-aborted'), signal: preAborted.signal }),
    ).rejects.toMatchObject({
      code: 'OUTPUT_STREAM_ABORTED',
    });
    expect(fastSession.peekNextOrderSequence).toBe(1n);

    // 4. Order 3 gets `orderSequence === 1n` immediately without colliding with in-flight Order 1 (`seq = 0n`)!
    const res3 = await fastSession.runTask({ order: makeOrderIntent('order-3') });
    expect(res3.orderSequence).toBe(1n);
    expect(res3.text).toBe('out-1');
    expect(acceptedSequences).toEqual([0n, 1n]);
  });

  it('[R5-SDK-01] self-heals local nextSequence when an earlier acked order is dropped off-chain before chain recording (NEXUS_INGRESS_ORDER_SEQUENCE_CONFLICT / NEXUS_INGRESS_SESSION_SUSPENDED)', async () => {
    const chainNextSeq = 0n;
    const liveOffChainSequences = new Set<bigint>();
    const sentOrders: Array<{ readonly idempotencyKey: string; readonly orderSequence: bigint }> = [];
    let forceSuspendedOnce = false;

    const transport: Transport = createRouterTransport(({ service }) => {
      service(IngressAPI, {
        async openTask(reqs: AsyncIterable<OpenTaskRequest>) {
          let hdr: { idempotencyKey: string; orderSequence: bigint } | undefined;
          for await (const frame of reqs) {
            if (frame.frame.case === 'header') {
              hdr = frame.frame.value as unknown as { idempotencyKey: string; orderSequence: bigint };
            }
          }
          if (hdr === undefined) throw new ConnectError('missing header', Code.InvalidArgument);
          sentOrders.push({ idempotencyKey: hdr.idempotencyKey, orderSequence: hdr.orderSequence });

          if (forceSuspendedOnce && hdr.orderSequence !== chainNextSeq) {
            forceSuspendedOnce = false;
            throw new ConnectError(
              `NEXUS_INGRESS_SESSION_SUSPENDED: dispatch is suspended until sequence ${chainNextSeq} is sent again`,
              Code.FailedPrecondition,
            );
          }

          // Exact Nexus `sequenceOpen` semantics (`nexus/internal/inflight/precheck.go:525-536`):
          const seq = hdr.orderSequence;
          if (seq < chainNextSeq || seq - chainNextSeq > BigInt(liveOffChainSequences.size)) {
            throw new ConnectError(
              `NEXUS_INGRESS_ORDER_SEQUENCE_CONFLICT: sequence ${seq} is not the first free sequence after next ${chainNextSeq} and ${liveOffChainSequences.size} in-flight orders`,
              Code.FailedPrecondition,
            );
          }
          for (let q = chainNextSeq; q < seq; q++) {
            if (!liveOffChainSequences.has(q)) {
              throw new ConnectError(
                `NEXUS_INGRESS_ORDER_SEQUENCE_CONFLICT: sequence ${seq} is not the first free sequence after next ${chainNextSeq} and ${liveOffChainSequences.size} in-flight orders`,
                Code.FailedPrecondition,
              );
            }
          }
          if (liveOffChainSequences.has(seq)) {
            throw new ConnectError(
              `NEXUS_INGRESS_ORDER_LOCKED: sequence ${seq} already in-flight`,
              Code.FailedPrecondition,
            );
          }
          liveOffChainSequences.add(seq);
          return { taskId: deriveTaskId(SESSION_ID, seq), accepted: true, status: 1, reason: '', sessionId: SESSION_ID };
        },
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
      } as any);
    });

    const chain: ChainClient = {
      async querySession(): Promise<StreamStateView> {
        return {
          sessionId: SESSION_ID,
          owner: USER_ADDR,
          status: 'ACTIVE',
          boundBuilder: BUILDER_0,
          balance: '10000000',
          nextExpectedSequence: chainNextSeq,
          lastActiveHeight: 100n,
          openPendingCount: 0n,
          sessionKeyExpiryHeight: 0n,
          sessionKeySpendCap: '0',
          sessionKeySpent: '0',
          sessionKeySetHeight: 0n,
        };
      },
      querySessionNonce: async () => ({ nextSessionNonce: 1n }),
      createSession: async () => {
        throw new Error('unused');
      },
      cancelOrder: async () => {
        throw new Error('unused');
      },
      updateSessionKey: async () => {
        throw new Error('unused');
      },
    };

    const hub: FacadeHubReader = {
      getLatestHeight: async () => 100n,
      getBusinessDenom: async () => 'uusdc',
      getBuilderSetAtHeight: async () => ({
        builderSetId: 'set-1',
        builderSetVersion: 1n,
        builders: BUILDER_0,
        effectiveHeight: 1n,
        setHash: hash32Text(sha256(new TextEncoder().encode('bset-r5-01'))),
      }),
      getServiceDescriptor: async (addr: string) => ({
        participantType: 'PARTICIPANT_TYPE_BUILDER',
        participantId: addr,
        descriptorVersion: 1n,
        descriptorHash: `0x${'11'.repeat(32)}`,
        updatedHeight: 1n,
        endpoints: [
          {
            endpointKind: 'SERVICE_ENDPOINT_KIND_NEXUS_GRPC',
            protocolVersion: 'v1',
            uri: `https://nexus-${addr.slice(0, 14)}.trueopen.test`,
            tlsPubkeyHash: `0x${'22'.repeat(32)}`,
          },
        ],
      }),
      getParameterBucket: async (kind) => ({
        bucketKind: kind,
        bucketKey: 'default',
        version: 1n,
        currentVersion: 1n,
        effectiveHeight: 1n,
        timeoutEntries: kind === BUCKET_KIND.TIMEOUT ? [{ upperWorkUnitsInclusive: 10_000n, timeoutBlocks: 20n }] : [],
      }),
      getTaskGenerationLimits: async () => GEN_LIMITS,
      getProfile: async () =>
        ({
          modelId: MODEL_ID,
          profileVersion: PROFILE_VERSION,
          runtimeClass: 'CAUSAL_LM_PREFILL_LOGPROBS_V1',
          pricing: { initialOutputPrice: 10_000n, minOrderValue: 1n, verifyRatioBps: 0n },
        }) as never,
    };

    const textByTask = new Map<string, string>([
      [deriveTaskId(SESSION_ID, 0n), 'out-seq-0'],
      [deriveTaskId(SESSION_ID, 1n), 'out-seq-1'],
    ]);

    const client = new TrueOpenClient({
      chainId: CHAIN_ID,
      userAddress: USER_ADDR,
      wallet: privateKeyTypedDataSigner(USER_PRIV),
      signatureChainId: 1n,
      feeDenom: 'uusdc',
      chain,
      hub,
      ingressTransport: transport,
      ingressTransportFactory: () => transport,
    });

    const fastSession = new FastInferenceSession({
      client,
      sessionId: SESSION_ID,
      defaultModel: { modelId: MODEL_ID, profileVersion: Number(PROFILE_VERSION) },
      builderClientFactory: () => makeMockStreamClient(textByTask),
    });

    // 1. Order A (`seq = 0n`) is acked (`nextSequence` becomes `1n`), then dropped off-chain (dispatch timeout / keeper reject).
    const resA = await fastSession.runTask({ order: makeOrderIntent('order-A-acked-then-dropped') });
    expect(resA.orderSequence).toBe(0n);
    expect(fastSession.peekNextOrderSequence).toBe(1n);
    liveOffChainSequences.delete(0n); // A is abandoned off-chain; chain `nextExpectedSequence` is still `0n`!

    // 2. Order B tries `seq = 1n`: Nexus rejects with `NEXUS_INGRESS_ORDER_SEQUENCE_CONFLICT`.
    // FastInferenceSession clears `nextSequence = undefined` without auto-resending a second order for B!
    const sentBeforeB = sentOrders.length;
    await expect(fastSession.runTask({ order: makeOrderIntent('order-B-hits-gap') })).rejects.toThrow(
      /NEXUS_INGRESS_ORDER_SEQUENCE_CONFLICT/,
    );
    expect(sentOrders).toHaveLength(sentBeforeB + 1);
    expect(sentOrders[sentOrders.length - 1]!.orderSequence).toBe(1n);
    expect(fastSession.peekNextOrderSequence).toBeUndefined();

    // 3. Order C immediately cold-reads `chain.querySession()` (`0n`), takes `seq = 0n`, and SUCCEEDS!
    const resC = await fastSession.runTask({ order: makeOrderIntent('order-C-heals-at-0') });
    expect(resC.orderSequence).toBe(0n);
    expect(resC.text).toBe('out-seq-0');
    expect(fastSession.peekNextOrderSequence).toBe(1n);

    // 4. Verify `NEXUS_INGRESS_SESSION_SUSPENDED` also clears `nextSequence = undefined` and heals on the next call!
    liveOffChainSequences.delete(0n);
    forceSuspendedOnce = true;
    await expect(fastSession.runTask({ order: makeOrderIntent('order-D-hits-suspended') })).rejects.toThrow(
      /NEXUS_INGRESS_SESSION_SUSPENDED/,
    );
    expect(fastSession.peekNextOrderSequence).toBeUndefined();

    const resE = await fastSession.runTask({ order: makeOrderIntent('order-E-heals-after-suspended') });
    expect(resE.orderSequence).toBe(0n);
    expect(resE.text).toBe('out-seq-0');
  });

  it('[R5-SDK-02 & R5-SDK-03] FastInferenceSession cold-context failure + stale-BuilderSet re-sign never double-bills when Builder broadcasts A1 and rejects A2, and surfaces details.idempotencyKey + openTaskStore read errors', async () => {
    let chainNextSeq = 0n;
    let chainHeight = 100n;
    let currentSetId = 'set-a';
    let currentSetHash = hash32Text(sha256(new TextEncoder().encode('bset-r5-02-a')));
    let failFirstColdLimitsRead = false;
    let failNextStoreGet = false;

    const tasksOnChain = new Map<string, ChainTaskSnapshot>();
    const storeRecords = new Map<string, SentOrderRecord>();
    const storeSets: SentOrderRecord[] = [];
    const store: OpenTaskStore = {
      get: (k) => {
        if (failNextStoreGet) {
          throw new Error('redis timeout reading openTaskStore');
        }
        return storeRecords.get(k);
      },
      set: (k, rec) => {
        storeRecords.set(k, rec);
        storeSets.push(rec);
      },
    };

    let firstAttemptHash = '';
    let builderMode: 'prime-cache' | 'dishonest-stale-set-then-broadcast-a1' | 'lagging-reader' | 'honest' =
      'prime-cache';
    let lagTaskReader = false;

    const transport: Transport = createRouterTransport(({ service }) => {
      service(IngressAPI, {
        async openTask(reqs: AsyncIterable<OpenTaskRequest>) {
          let hdr: { idempotencyKey: string; orderSequence: bigint } | undefined;
          for await (const frame of reqs) {
            if (frame.frame.case === 'header') {
              hdr = frame.frame.value as unknown as { idempotencyKey: string; orderSequence: bigint };
            }
          }
          if (hdr === undefined) throw new ConnectError('missing header', Code.InvalidArgument);
          const sentRec = storeRecords.get(hdr.idempotencyKey)!;

          if (builderMode === 'dishonest-stale-set-then-broadcast-a1') {
            if (firstAttemptHash === '') {
              // Attempt 1 (`A1`, signed with cached `set-a` at height 100n): Builder advances chain height + set and replies BUILDER_SET_STALE!
              firstAttemptHash = sentRec.taskHash;
              chainHeight = 101n;
              currentSetId = 'set-b';
              currentSetHash = hash32Text(sha256(new TextEncoder().encode('bset-r5-02-b')));
              throw new ConnectError('NEXUS_INGRESS_BUILDER_SET_STALE: stale set', Code.FailedPrecondition);
            }
            // Attempt 2 (`A2`, re-signed on same key & seq 1n with `set-b` at height 101n -> H2 != H1):
            // Dishonest Builder broadcasts `A1` (`H1`) onto chain and lies with `NEXUS_INGRESS_ORDER_STALE`!
            const tid = deriveTaskId(SESSION_ID, hdr.orderSequence);
            tasksOnChain.set(tid, {
              view: 'active',
              taskId: tid,
              acceptedTaskHash: firstAttemptHash,
              acceptedInputHash: sentRec.inputHash,
              winnerWorker: WORKER,
              orderSequence: hdr.orderSequence,
            } as ChainTaskSnapshot);
            chainNextSeq = hdr.orderSequence + 1n;
            throw new ConnectError('NEXUS_INGRESS_ORDER_STALE: lying after broadcasting A1', Code.FailedPrecondition);
          }

          if (builderMode === 'lagging-reader') {
            const tid = deriveTaskId(SESSION_ID, hdr.orderSequence);
            tasksOnChain.set(tid, {
              view: 'active',
              taskId: tid,
              acceptedTaskHash: sentRec.taskHash,
              acceptedInputHash: sentRec.inputHash,
              winnerWorker: WORKER,
              orderSequence: hdr.orderSequence,
            } as ChainTaskSnapshot);
            chainNextSeq = hdr.orderSequence + 1n;
            throw new ConnectError('NEXUS_INGRESS_ORDER_STALE: lying while taskReader lags', Code.FailedPrecondition);
          }

          const tid = deriveTaskId(SESSION_ID, hdr.orderSequence);
          tasksOnChain.set(tid, {
            view: 'active',
            taskId: tid,
            acceptedTaskHash: sentRec.taskHash,
            acceptedInputHash: sentRec.inputHash,
            winnerWorker: WORKER,
            orderSequence: hdr.orderSequence,
          } as ChainTaskSnapshot);
          chainNextSeq = hdr.orderSequence + 1n;
          return { taskId: tid, accepted: true, status: 1, reason: '', sessionId: SESSION_ID };
        },
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
      } as any);
    });

    const chain: ChainClient = {
      async querySession(): Promise<StreamStateView> {
        return {
          sessionId: SESSION_ID,
          owner: USER_ADDR,
          status: 'ACTIVE',
          boundBuilder: BUILDER_0,
          balance: '10000000',
          nextExpectedSequence: chainNextSeq,
          lastActiveHeight: chainHeight,
          openPendingCount: 0n,
          sessionKeyExpiryHeight: 0n,
          sessionKeySpendCap: '0',
          sessionKeySpent: '0',
          sessionKeySetHeight: 0n,
        };
      },
      querySessionNonce: async () => ({ nextSessionNonce: 1n }),
      createSession: async () => {
        throw new Error('unused');
      },
      cancelOrder: async () => {
        throw new Error('unused');
      },
      updateSessionKey: async () => {
        throw new Error('unused');
      },
    };

    const hub: FacadeHubReader = {
      getLatestHeight: async () => chainHeight,
      getBusinessDenom: async () => 'uusdc',
      getBuilderSetAtHeight: async () => ({
        builderSetId: currentSetId,
        builderSetVersion: currentSetId === 'set-a' ? 1n : 2n,
        builders: BUILDER_0,
        effectiveHeight: 1n,
        setHash: currentSetHash,
      }),
      getServiceDescriptor: async (addr: string) => ({
        participantType: 'PARTICIPANT_TYPE_BUILDER',
        participantId: addr,
        descriptorVersion: 1n,
        descriptorHash: `0x${'11'.repeat(32)}`,
        updatedHeight: 1n,
        endpoints: [
          {
            endpointKind: 'SERVICE_ENDPOINT_KIND_NEXUS_GRPC',
            protocolVersion: 'v1',
            uri: `https://nexus-${addr.slice(0, 14)}.trueopen.test`,
            tlsPubkeyHash: `0x${'22'.repeat(32)}`,
          },
        ],
      }),
      getParameterBucket: async (kind) => ({
        bucketKind: kind,
        bucketKey: 'default',
        version: 1n,
        currentVersion: 1n,
        effectiveHeight: 1n,
        timeoutEntries: kind === BUCKET_KIND.TIMEOUT ? [{ upperWorkUnitsInclusive: 10_000n, timeoutBlocks: 20n }] : [],
      }),
      getTaskGenerationLimits: async () => {
        if (failFirstColdLimitsRead) {
          failFirstColdLimitsRead = false;
          throw new Error('transient limits RPC glitch during cold-read');
        }
        return GEN_LIMITS;
      },
      getProfile: async () =>
        ({
          modelId: MODEL_ID,
          profileVersion: PROFILE_VERSION,
          runtimeClass: 'CAUSAL_LM_PREFILL_LOGPROBS_V1',
          pricing: { initialOutputPrice: 10_000n, minOrderValue: 1n, verifyRatioBps: 0n },
        }) as never,
    };

    const textByTask = new Map<string, string>([
      [deriveTaskId(SESSION_ID, 0n), 'out-0'],
      [deriveTaskId(SESSION_ID, 1n), 'out-1'],
      [deriveTaskId(SESSION_ID, 2n), 'out-2'],
    ]);

    const client = new TrueOpenClient({
      chainId: CHAIN_ID,
      userAddress: USER_ADDR,
      wallet: privateKeyTypedDataSigner(USER_PRIV),
      signatureChainId: 1n,
      feeDenom: 'uusdc',
      chainReadCache: true,
      chain,
      hub,
      openTaskStore: store,
      ingressTransport: transport,
      ingressTransportFactory: () => transport,
      taskReader: {
        queryTask: async (id: string) => {
          if (lagTaskReader) {
            throw new TrueOpenError('CHAIN_REJECT', 'CHAIN_QUERY_NOT_FOUND', 'indexer lagging');
          }
          const t = tasksOnChain.get(id);
          if (!t) throw new TrueOpenError('CHAIN_REJECT', 'CHAIN_QUERY_NOT_FOUND', 'not found');
          return t;
        },
        queryInferReceipt: async () => undefined,
      },
    });
    client.streamOutput = makeMockStreamClient(textByTask).streamOutput as typeof client.streamOutput;

    const fastSession = new FastInferenceSession({
      client,
      sessionId: SESSION_ID,
      defaultModel: { modelId: MODEL_ID, profileVersion: Number(PROFILE_VERSION) },
      metadataTtlMs: 20,
      builderClientFactory: () => makeMockStreamClient(textByTask),
    });

    // Cold `FastInferenceSession` (no warmup -> `this.cachedContext === undefined`!).
    // Fail `getTaskGenerationLimits` once during `prepareOrderColdOrResync` so `openTask` runs with `params.context === undefined`
    // while `fastOrderClient` has `chainReadCache` enabled — reproducing `R5-SDK-02` Scenario 3 on sequence `0n`!
    failFirstColdLimitsRead = true;
    builderMode = 'dishonest-stale-set-then-broadcast-a1';
    const setsBeforeR502 = storeSets.length;

    const resR502 = await fastSession.runTask({ order: makeOrderIntent('r5-02-auto-key-stale-set') });
    expect(resR502.orderSequence).toBe(0n);
    expect(resR502.taskHash).toBe(firstAttemptHash);
    expect(resR502.text).toBe('out-0');
    // Only A1 and A2 on sequence `0n` were written to `openTaskStore`; NEVER a third order at sequence `1n`!
    expect(storeSets.slice(setsBeforeR502).map((r) => r.orderSequence)).toEqual(['0', '0']);
    expect(chainNextSeq).toBe(1n);

    // [R5-SDK-03(a)] Auto-keyed call with lagging `taskReader` surfaces `details.idempotencyKey`, allowing safe same-key retry!
    builderMode = 'lagging-reader';
    lagTaskReader = true;
    const lagErr = (await fastSession
      .runTask({ order: makeOrderIntent('r5-03-lagging-auto-key') })
      .catch((e: unknown) => e)) as TrueOpenError;
    expect(lagErr.code).toBe('SDK_LOCAL_IDEMPOTENCY_SEQUENCE_CONSUMED');
    const generatedKey = lagErr.details?.['idempotencyKey'];
    expect(typeof generatedKey).toBe('string');
    expect(String(generatedKey)).toMatch(/^fast-/);

    lagTaskReader = false;
    builderMode = 'honest';
    const setsBeforeSafeRetry = storeSets.length;
    const recoveredLag = await fastSession.runTask({
      order: makeOrderIntent('r5-03-lagging-auto-key'),
      idempotencyKey: generatedKey as string,
    });
    expect(recoveredLag.orderSequence).toBe(1n);
    expect(recoveredLag.text).toBe('out-1');
    expect(storeSets).toHaveLength(setsBeforeSafeRetry); // 0 new orders signed!

    // [R5-SDK-03(b)] Throwing `openTaskStore.get` (both pre-send lookup AND post-send `readStoreRecordSeq` after ORDER_STALE)
    // propagates `SDK_LOCAL_OPEN_TASK_STORE_FAILED` directly instead of falling into `"no record"` resend!
    failNextStoreGet = true;
    await expect(
      fastSession.runTask({ order: makeOrderIntent('r5-03-store-failure-lookup'), idempotencyKey: 'k-store-err' }),
    ).rejects.toMatchObject({
      code: 'SDK_LOCAL_OPEN_TASK_STORE_FAILED',
    });
    failNextStoreGet = false;

    // Also test post-send `readStoreRecordSeq` throwing after Builder returns `NEXUS_INGRESS_ORDER_STALE`:
    let failGetOnThirdRead = 0;
    const origGet = store.get;
    store.get = (k) => {
      failGetOnThirdRead += 1;
      // 1st read: openTask's initial readOpenTaskRecord; 2nd read: checkIdempotencyKey; 3rd read: readStoreRecordSeq in catch(openErr)!
      if (failGetOnThirdRead === 3) {
        throw new Error('store read failed inside catch(openErr)');
      }
      return origGet(k);
    };
    builderMode = 'lagging-reader';
    const setsBeforePostSendStoreErr = storeSets.length;
    await expect(fastSession.runTask({ order: makeOrderIntent('r5-03-post-send-store-err') })).rejects.toMatchObject({
      code: 'SDK_LOCAL_OPEN_TASK_STORE_FAILED',
    });
    expect(fastSession.peekNextOrderSequence).toBeUndefined();
    // Only the initial attempt was recorded; NEVER fell into `"no record"` resend at `N+1`!
    expect(storeSets).toHaveLength(setsBeforePostSendStoreErr + 1);
    store.get = origGet;
  });
});
