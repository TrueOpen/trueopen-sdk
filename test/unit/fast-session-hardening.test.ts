import { Code, ConnectError, createRouterTransport } from '@connectrpc/connect';
import { secp256k1 } from '@noble/curves/secp256k1';
import { describe, expect, it } from 'vitest';
import { TrueOpenClient } from '../../src/client';
import type {
  FacadeHubReader,
  OpenTaskParams,
  OpenTaskResult,
  OutputStreamEvent,
} from '../../src/client';
import {
  DEFAULT_FAST_METADATA_TTL_MS,
  FastInferenceSession,
} from '../../src/fast-session';
import { hash32Text } from '../../src/codec/hash32';
import { sha256 } from '../../src/codec/hash';
import { TrueOpenError } from '../../src/errors/errors';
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
import { randomBytes } from '@noble/hashes/utils';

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

describe('FastInferenceSession Audit Hardening (S-1, S-2, S-3, S-4, S-6, S-8)', () => {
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

  it('[S-1] enforces bounded metadataTtlMs and immediately invalidates + retries once on stale session/pricing/descriptor errors', async () => {
    expect(DEFAULT_FAST_METADATA_TTL_MS).toBe(30_000);

    let activeBoundBuilder = BUILDER_0;
    let sessionQueries = 0;
    let openAttempts = 0;
    const textByTask = new Map<string, string>();

    const chain: ChainClient = {
      async querySession(): Promise<StreamStateView> {
        sessionQueries++;
        return {
          sessionId: SESSION_ID,
          owner: USER_ADDR,
          status: 'ACTIVE',
          boundBuilder: activeBoundBuilder,
          balance: '10000000',
          nextExpectedSequence: 0n,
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
      getTaskGenerationLimits: async () => ({
        maxOutputTokens: 8192n,
        topKMax: 256n,
        stopSequenceMaxItems: 8n,
        stopSequenceMaxBytesEach: 64n,
        stopSequenceMaxTotalBytes: 256n,
        stopTokenMaxItems: 8n,
      }),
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

    let simulateStaleMetadataFailureOnce = false;
    client.openTask = async (p: OpenTaskParams): Promise<OpenTaskResult> => {
      openAttempts++;
      if (simulateStaleMetadataFailureOnce) {
        simulateStaleMetadataFailureOnce = false;
        activeBoundBuilder = BUILDER_1;
        throw new TrueOpenError(
          'NEXUS_INGRESS',
          'NEXUS_INGRESS_BUILDER_NOT_BOUND',
          'session boundBuilder moved to BUILDER_1',
        );
      }
      const seq = p.orderSequence ?? 0n;
      const tid = deriveTaskId(SESSION_ID, seq);
      textByTask.set(tid, `reply-${seq.toString(10)}-${activeBoundBuilder.slice(-4)}`);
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

    simulateStaleMetadataFailureOnce = true;
    const recovered = await fastSession.runTask({ order: makeOrderIntent('after takeover') });
    expect(openAttempts).toBe(2);
    expect(sessionQueries).toBeGreaterThanOrEqual(2);
    expect(recovered.orderSequence).toBe(0n);
    expect(recovered.text).toBe(`reply-0-${BUILDER_1.slice(-4)}`);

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
      getTaskGenerationLimits: async () => ({
        maxOutputTokens: 8192n,
        topKMax: 256n,
        stopSequenceMaxItems: 8n,
        stopSequenceMaxBytesEach: 64n,
        stopSequenceMaxTotalBytes: 256n,
        stopTokenMaxItems: 8n,
      }),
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

  it('[S-3 & S-8] serializes concurrent nextSequence allocation under an async mutex and preserves explicit idempotencyKey sequence on retry', async () => {
    let chainNextSeq = 0n;
    const submittedSeqs: bigint[] = [];
    const replayByIdemKey = new Map<string, OpenTaskResult>();
    const textByTask = new Map<string, string>();
    const genLimits = {
      maxOutputTokens: 8192n,
      topKMax: 256n,
      stopSequenceMaxItems: 8n,
      stopSequenceMaxBytesEach: 64n,
      stopSequenceMaxTotalBytes: 256n,
      stopTokenMaxItems: 8n,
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
          nextExpectedSequence: chainNextSeq,
          lastActiveHeight: 100n,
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
      ingressTransport: createRouterTransport(() => {}),
    });

    client.openTask = async (p: OpenTaskParams): Promise<OpenTaskResult> => {
      await new Promise((r) => setTimeout(r, 10));
      const existing = replayByIdemKey.get(p.idempotencyKey);
      if (existing !== undefined) {
        if (p.orderSequence !== existing.orderSequence) {
          throw new TrueOpenError(
            'SDK_LOCAL',
            'SDK_LOCAL_IDEMPOTENCY_KEY_REUSED',
            `idempotency key ${p.idempotencyKey} reused with seq ${p.orderSequence} != ${existing.orderSequence}`,
          );
        }
        return existing;
      }
      const seq = p.orderSequence!;
      if (seq !== chainNextSeq) {
        throw new TrueOpenError(
          'NEXUS_INGRESS',
          'NEXUS_INGRESS_ORDER_STALE',
          `expected ${chainNextSeq}, got ${seq}`,
        );
      }
      chainNextSeq = seq + 1n;
      submittedSeqs.push(seq);
      const tid = deriveTaskId(SESSION_ID, seq);
      textByTask.set(tid, `concurrent-${seq.toString(10)}`);
      const res: OpenTaskResult = {
        taskId: tid,
        sessionId: SESSION_ID,
        accepted: true,
        status: 1,
        reason: '',
        taskHash: hash32Text(sha256(new TextEncoder().encode(tid))),
        context: {
          chainId: CHAIN_ID,
          sessionAnchorHeight: 100n,
          builderSetId: 'set-1',
          builderSetHash: `0x${'33'.repeat(32)}`,
          timeoutBucketVersion: 1n,
          generationLimits: genLimits,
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
      replayByIdemKey.set(p.idempotencyKey, res);
      return res;
    };

    const fastSession = new FastInferenceSession({
      client,
      sessionId: SESSION_ID,
      initialOrderSequence: 0n,
      builderClientFactory: () => makeMockStreamClient(textByTask),
    });

    const results = await Promise.all([
      fastSession.runTask({ order: makeOrderIntent('c0'), idempotencyKey: 'explicit-idem-0' }),
      fastSession.runTask({ order: makeOrderIntent('c1') }),
      fastSession.runTask({ order: makeOrderIntent('c2') }),
      fastSession.runTask({ order: makeOrderIntent('c3') }),
    ]);

    expect(submittedSeqs).toEqual([0n, 1n, 2n, 3n]);
    expect(results.map((r) => r.orderSequence)).toEqual([0n, 1n, 2n, 3n]);
    expect(fastSession.peekNextOrderSequence).toBe(4n);

    const replayed = await fastSession.runTask({
      order: makeOrderIntent('c0'),
      idempotencyKey: 'explicit-idem-0',
    });
    expect(replayed.orderSequence).toBe(0n);
    expect(replayed.text).toBe('concurrent-0');
    expect(fastSession.peekNextOrderSequence).toBe(4n);
  });

  it('[S-4] does not fabricate FinishReasonV1.EOS_TOKEN when terminal output fallback has no Worker-signed Fin', async () => {
    const tid = deriveTaskId(SESSION_ID, 0n);
    const taskHashHex = hash32Text(sha256(new TextEncoder().encode(tid)));
    const chunkBytes = new TextEncoder().encode('truncated output without signed fin');
    const rootHex = hash32Text(outputMmrRoot([chunkBytes]));
    const genLimits = {
      maxOutputTokens: 8192n,
      topKMax: 256n,
      stopSequenceMaxItems: 8n,
      stopSequenceMaxBytesEach: 64n,
      stopSequenceMaxTotalBytes: 256n,
      stopTokenMaxItems: 8n,
    };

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
        generationLimits: genLimits,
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
