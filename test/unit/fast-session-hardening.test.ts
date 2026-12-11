import { Code, ConnectError, createRouterTransport } from '@connectrpc/connect';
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
import { FinishReasonV1 } from '../../src/gen/task/v1/evidence_pb.js';
import { deriveTaskId } from '../../src/order/order-signing';
import { defaultGenerationParams } from '../../src/order/task-order-input';
import type { TaskOrderIntent } from '../../src/order/task-order-input';
import { DEADLINE_LATENCY_CLASS, TASK_TYPE } from '../../src/order/task-order';
import { outputHash as outputMmrRoot } from '../../src/output/output-commitment';
import { ethSecp256k1Address } from '../../src/signer/eth-secp256k1';
import { privateKeyTypedDataSigner } from '../../src/signer/typed-data-signer';
import type { ChainClient } from '../../src/transport/chain-client';
import { BUCKET_KIND } from '../../src/types/hub';
import type { StreamStateView } from '../../src/types/node';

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

  it('[R2-SDK-01(b) + B/S-1 + R2-SDK-03] retries NEXUS_INGRESS_BUILDER_NOT_BOUND only when chain sequence is still N, reusing exact (K, N) without SDK_LOCAL_IDEMPOTENCY_KEY_REUSED', async () => {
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
        // Pre-broadcast rejection: chainNextSeq stays 0n!
        throw new TrueOpenError(
          'NEXUS_INGRESS',
          'NEXUS_INGRESS_BUILDER_NOT_BOUND',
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
});
