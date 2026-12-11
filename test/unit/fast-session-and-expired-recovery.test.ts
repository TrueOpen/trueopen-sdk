import { create } from '@bufbuild/protobuf';
import { Code, ConnectError, createRouterTransport } from '@connectrpc/connect';
import type { Transport } from '@connectrpc/connect';
import { secp256k1 } from '@noble/curves/secp256k1';
import { describe, expect, it } from 'vitest';
import { TrueOpenClient } from '../../src/client';
import type {
  FacadeHubReader,
  OpenTaskBuilderResult,
  OpenTaskParams,
  OpenTaskResult,
  OutputStreamEvent,
  OutputTaskReader,
} from '../../src/client';
import {
  DEFAULT_FAST_METADATA_TTL_MS,
  FastInferenceSession,
} from '../../src/fast-session';
import { hash32Text } from '../../src/codec/hash32';
import { sha256 } from '../../src/codec/hash';
import { mmrPrefixRoot } from '../../src/codec/mmr';
import { TrueOpenError } from '../../src/errors/errors';
import { DispatchResultHeaderV1Schema } from '../../src/gen/nexus/v1/dispatch_pb.js';
import type { DispatchResultHeaderV1 } from '../../src/gen/nexus/v1/dispatch_pb.js';
import {
  IngressAPI,
  SubscribeOutputResponseSchema,
} from '../../src/gen/nexus/v1/ingress_pb.js';
import type {
  FetchTaskDataRequest,
  GetTaskDataMetadataRequest,
  SubscribeOutputRequest,
  SubscribeOutputResponse,
} from '../../src/gen/nexus/v1/ingress_pb.js';
import type { HandlerContext } from '@connectrpc/connect';
import {
  DispatchAcceptV1Schema,
  DispatchRecordStatusV1,
  DispatchTicketV1Schema,
} from '../../src/gen/task/v1/dispatch_pb.js';
import { FinishReasonV1 } from '../../src/gen/task/v1/evidence_pb.js';
import { deriveTaskId } from '../../src/order/order-signing';
import { defaultGenerationParams } from '../../src/order/task-order-input';
import type { TaskOrderIntent } from '../../src/order/task-order-input';
import { DEADLINE_LATENCY_CLASS, TASK_TYPE } from '../../src/order/task-order';
import {
  OUTPUT_MMR_DOMAIN,
  outputChunkSigningDigest,
  outputFinSigningDigest,
  outputHash as outputMmrRoot,
} from '../../src/output/output-commitment';
import {
  dispatchAcceptDigest,
  dispatchResultHeaderDigest,
  dispatchTicketDigest,
} from '../../src/output/dispatch-proof';
import { ethSecp256k1Address } from '../../src/signer/eth-secp256k1';
import { secp256k1PublicKey } from '../../src/signer/secp256k1';
import { privateKeyTypedDataSigner } from '../../src/signer/typed-data-signer';
import type { ChainClient } from '../../src/transport/chain-client';
import { BUCKET_KIND } from '../../src/types/hub';
import type { ServiceKeyBinding } from '../../src/types/hub';
import type { ChainTaskSnapshot, InferReceiptView, StreamStateView } from '../../src/types/node';
import { fromHex } from '../../src/util/bytes';
import {
  DRAW_MODEL_ID,
  DRAW_PROFILE_VERSION,
  DRAW_VRF_SEED,
  drawChain,
  drawTicketFields,
  seedDrawChain,
} from '../helpers/dispatch-draw-fixture';
import type { DrawOrder } from '../helpers/dispatch-draw-fixture';

const CHAIN_ID = 'trueopen-localnet-1';
const RAW_SESSION = new Uint8Array(32).fill(0x9a);
const SESSION_ID = hash32Text(RAW_SESSION);
const EPOCH_SEED = new Uint8Array(32).fill(0x5e);
const SNAPSHOT_ID = new Uint8Array(32).fill(0x09);

const priv = (b: number): Uint8Array => new Uint8Array(32).fill(b);
const pub = (k: Uint8Array): Uint8Array => secp256k1.getPublicKey(k, true);
const sign = (digest: Uint8Array, key: Uint8Array): Uint8Array =>
  secp256k1.sign(digest, key).toCompactRawBytes();

const USER_PRIV = priv(0x51);
const USER_ADDR = ethSecp256k1Address(pub(USER_PRIV), 'trueopen');

const BUILDER_0_PRIV = priv(0x11);
const BUILDER_1_PRIV = priv(0x12);
const BUILDER_2_PRIV = priv(0x13);
const WORKER_PRIV = priv(0x22);

const BUILDER_0 = ethSecp256k1Address(pub(BUILDER_0_PRIV), 'trueopen');
const BUILDER_1 = ethSecp256k1Address(pub(BUILDER_1_PRIV), 'trueopen');
const BUILDER_2 = ethSecp256k1Address(pub(BUILDER_2_PRIV), 'trueopen');
const WORKER = ethSecp256k1Address(pub(WORKER_PRIV), 'trueopen');

const SERVICE_PUBKEYS: Record<string, Uint8Array> = {
  [BUILDER_0]: pub(BUILDER_0_PRIV),
  [BUILDER_1]: pub(BUILDER_1_PRIV),
  [BUILDER_2]: pub(BUILDER_2_PRIV),
  [WORKER]: pub(WORKER_PRIV),
};

function makeOrderIntent(prompt: string): TaskOrderIntent {
  return {
    modelId: DRAW_MODEL_ID,
    profileVersion: Number(DRAW_PROFILE_VERSION),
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

function buildSignedAttemptAndFrames(params: {
  readonly orderSeq: bigint;
  readonly earliestSubmitHeight: bigint;
  readonly rawTaskHash: Uint8Array;
  readonly builderAddr: string;
  readonly builderPriv: Uint8Array;
  readonly words: readonly string[];
}) {
  const order: DrawOrder = {
    chainId: CHAIN_ID,
    sessionId: RAW_SESSION,
    orderSequence: params.orderSeq,
    earliestSubmitHeight: params.earliestSubmitHeight,
  };
  const taskIdHex = deriveTaskId(SESSION_ID, params.orderSeq);
  const rawTaskId = fromHex(taskIdHex.slice(2));
  const h32 = (b: number): Uint8Array => new Uint8Array(32).fill(b);
  const target = {
    candidatePoolSnapshotId: SNAPSHOT_ID,
    slot: 1,
    slotVersion: 1n,
    operatorAddress: WORKER,
  };
  const ticket = create(DispatchTicketV1Schema, {
    schemaVersion: 1,
    chainId: CHAIN_ID,
    taskId: rawTaskId,
    taskHash: params.rawTaskHash,
    sessionId: RAW_SESSION,
    orderSequence: params.orderSeq,
    builderAddress: params.builderAddr,
    candidatePoolSnapshotId: SNAPSHOT_ID,
    ...drawTicketFields(order, EPOCH_SEED, DRAW_VRF_SEED),
    rosterHash: h32(7),
    handraiseRootDigest: h32(6),
    dispatchRound: 1,
    rank: 1,
    target,
    acceptDeadlineMs: 500n,
    inputHash: h32(5),
    boundChangeHeight: 10n,
    serviceAuthorizationNonce: 1n,
  });
  ticket.builderServiceSignature = sign(dispatchTicketDigest(ticket), params.builderPriv);
  const ticketHash = dispatchTicketDigest(ticket);

  const accept = create(DispatchAcceptV1Schema, {
    schemaVersion: 1,
    chainId: CHAIN_ID,
    taskId: rawTaskId,
    taskHash: params.rawTaskHash,
    dispatchTicketHash: ticketHash,
    member: target,
    serviceAuthorizationNonce: 1n,
  });
  accept.serviceSignature = sign(dispatchAcceptDigest(accept), WORKER_PRIV);

  const makeHeader = (status: DispatchRecordStatusV1): DispatchResultHeaderV1 => {
    const h = create(DispatchResultHeaderV1Schema, {
      taskId: rawTaskId,
      winnerTicket: ticket,
      accept,
      recordStatus: status,
      serviceAuthorizationNonce: 1n,
    });
    h.builderServiceSignature = sign(dispatchResultHeaderDigest(h), params.builderPriv);
    return h;
  };

  const texts = params.words.map((w) => new TextEncoder().encode(w));
  const chunks = texts.map((text, i): SubscribeOutputResponse => {
    const seq = BigInt(i);
    const mmrRoot = mmrPrefixRoot(OUTPUT_MMR_DOMAIN, texts, i + 1);
    const workerSignature = sign(
      outputChunkSigningDigest({
        chainId: CHAIN_ID,
        taskHash: params.rawTaskHash,
        dispatchTicketHash: ticketHash,
        seq,
        mmrRoot,
      }),
      WORKER_PRIV,
    );
    return {
      frame: {
        case: 'chunk',
        value: {
          seq,
          text,
          mmrRoot,
          dispatchTicketHash: ticketHash,
          workerSignature,
          attachment: new Uint8Array(),
          attachmentSignature: new Uint8Array(),
          cumulativeGeneratedTokens: BigInt(i + 1),
        },
      },
    } as unknown as SubscribeOutputResponse;
  });

  const finalSeq = BigInt(texts.length - 1);
  const finalRoot = mmrPrefixRoot(OUTPUT_MMR_DOMAIN, texts, texts.length);
  const finSig = sign(
    outputFinSigningDigest({
      chainId: CHAIN_ID,
      taskHash: params.rawTaskHash,
      dispatchTicketHash: ticketHash,
      finalSeq,
      outputMmrRoot: finalRoot,
      finishReason: FinishReasonV1.EOS_TOKEN,
    }),
    WORKER_PRIV,
  );
  const fin = {
    frame: {
      case: 'fin',
      value: {
        finalSeq,
        outputMmrRoot: finalRoot,
        dispatchTicketHash: ticketHash,
        finishReason: FinishReasonV1.EOS_TOKEN,
        workerSignature: finSig,
      },
    },
  } as unknown as SubscribeOutputResponse;

  return {
    taskIdHex,
    ticketHash,
    ticketHex: hash32Text(ticketHash),
    makeHeader,
    chunks,
    fin,
    finalRootHex: hash32Text(finalRoot),
    texts,
  };
}

describe('FastInferenceSession Multi-Builder Hedged Pre-Record TTFT & Zero-RTT Order Prep', () => {
  it('hedges 3 Builders in parallel (Builders 0 & 1 hang 120s, Builder 2 wins at t=15ms -> firstChunkMs < 50ms, aborts 0 & 1 immediately, prepMs == 0ms on task #2, and auto-resyncs sequence mismatch)', async () => {
    const draw = drawChain();
    for (const seq of [0n, 1n, 2n, 5n]) {
      for (const b of [BUILDER_0, BUILDER_1, BUILDER_2]) {
        seedDrawChain(
          draw,
          { chainId: CHAIN_ID, sessionId: RAW_SESSION, orderSequence: seq, earliestSubmitHeight: 100n },
          EPOCH_SEED,
          { builder: b, snapshotId: SNAPSHOT_ID, operator: WORKER, slot: 1, slotVersion: 1n },
        );
      }
    }

    let chainNextSeq = 0n;
    const recordedTasks = new Map<
      string,
      { readonly taskHash: string; readonly ticketHex: string; readonly seq: bigint }
    >();

    const taskReader: OutputTaskReader = {
      async queryTask(taskId: string): Promise<ChainTaskSnapshot> {
        const rec = recordedTasks.get(taskId);
        if (!rec) {
          throw new TrueOpenError('CHAIN_REJECT', 'CHAIN_QUERY_NOT_FOUND', 'not recorded yet');
        }
        return {
          view: 'active',
          taskId,
          acceptedTaskHash: rec.taskHash,
          winnerWorker: WORKER,
          dispatchTicketHash: rec.ticketHex,
          modelId: DRAW_MODEL_ID,
          profileVersion: DRAW_PROFILE_VERSION,
          orderSequence: rec.seq,
          acceptedInputHash: `0x${'aa'.repeat(32)}`,
          taskPhase: 'INFER_PENDING',
        };
      },
      async queryInferReceipt() {
        return undefined;
      },
    };

    const builderSetHash = hash32Text(sha256(new TextEncoder().encode('bset-3')));
    let rpcReadsDuringStream = 0;
    let countingCriticalPath = false;

    const hub: FacadeHubReader = {
      getLatestHeight: async () => 100n,
      getBusinessDenom: async () => 'uusdc',
      getBuilderSetAtHeight: async () => ({
        builderSetId: 'set-1',
        builderSetVersion: 1n,
        builders: `${BUILDER_0},${BUILDER_1},${BUILDER_2}`,
        effectiveHeight: 1n,
        setHash: builderSetHash,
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
        timeoutEntries:
          kind === BUCKET_KIND.TIMEOUT
            ? [{ upperWorkUnitsInclusive: 10_000n, timeoutBlocks: 20n }]
            : [],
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
          modelId: DRAW_MODEL_ID,
          profileVersion: DRAW_PROFILE_VERSION,
          runtimeClass: 'CAUSAL_LM_PREFILL_LOGPROBS_V1',
          pricing: {
            initialOutputPrice: 10_000n,
            minOrderValue: 1n,
            verifyRatioBps: 0n,
          },
        }) as never,
      getEpochLengthBlocks: async () => {
        if (countingCriticalPath) rpcReadsDuringStream++;
        return draw.reader.getEpochLengthBlocks();
      },
      getBeacon: async (h) => {
        if (countingCriticalPath) rpcReadsDuringStream++;
        return draw.reader.getBeacon(h);
      },
      getBuilderVrfKey: async (b) => {
        if (countingCriticalPath) rpcReadsDuringStream++;
        return draw.reader.getBuilderVrfKey(b);
      },
      getCandidatePoolSnapshot: (id) => draw.reader.getCandidatePoolSnapshot(id),
      getCandidatePoolSnapshotMember: (id, op, mid, ver) =>
        draw.reader.getCandidatePoolSnapshotMember(id, op, mid, ver),
      getCurrentServiceKey: async (pt: string, addr: string): Promise<ServiceKeyBinding> => {
        if (countingCriticalPath && pt === 'PARTICIPANT_TYPE_BUILDER') rpcReadsDuringStream++;
        const key = SERVICE_PUBKEYS[addr];
        if (!key) throw new Error(`missing key for ${addr}`);
        return {
          participantType: pt,
          operatorAddress: addr,
          serviceAddress: addr,
          servicePubKey: key,
          status: 'ACTIVE',
          serviceAuthorizationNonce: 1n,
        };
      },
    };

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

    // Track per-Builder stream lifecycle & exact abort timestamps
    const idleStreamState: Record<string, { opened: number; aborted: boolean; abortedAtMs?: number }> = {
      [BUILDER_0]: { opened: 0, aborted: false },
      [BUILDER_1]: { opened: 0, aborted: false },
      [BUILDER_2]: { opened: 0, aborted: false },
    };

    const currentTaskArtifacts = new Map<string, ReturnType<typeof buildSignedAttemptAndFrames>>();

    const transportForBuilder = (builderAddr: string): Transport =>
      createRouterTransport(({ service }) => {
        service(IngressAPI, {
          async *subscribeOutput(req: SubscribeOutputRequest, context: HandlerContext) {
            idleStreamState[builderAddr]!.opened++;
            const taskIdHex = req.taskId;
            if (builderAddr === BUILDER_0 || builderAddr === BUILDER_1) {
              // Builders 0 & 1 lost VRF draw and hang idle for 120s until aborted!
              await new Promise<void>((resolve, reject) => {
                const timer = setTimeout(resolve, 120_000);
                const onAbort = () => {
                  clearTimeout(timer);
                  idleStreamState[builderAddr]!.aborted = true;
                  idleStreamState[builderAddr]!.abortedAtMs = performance.now();
                  reject(new ConnectError('canceled', Code.Canceled));
                };
                if (context.signal.aborted) onAbort();
                else context.signal.addEventListener('abort', onAbort, { once: true });
              });
              return;
            }

            // Builder 2 won the VRF draw and streams verified pre-record frames at t = 15ms!
            await new Promise((r) => setTimeout(r, 15));
            const art = currentTaskArtifacts.get(taskIdHex)!;
            yield create(SubscribeOutputResponseSchema, {
              dispatchResult: art.makeHeader(DispatchRecordStatusV1.PENDING),
            });
            yield art.chunks[0]!;
            yield art.chunks[1]!;

            // Confirm record on chain 5ms later and finish stream
            await new Promise((r) => setTimeout(r, 5));
            recordedTasks.set(taskIdHex, {
              taskHash: hash32Text(art.makeHeader(DispatchRecordStatusV1.RECORDED).winnerTicket!.taskHash),
              ticketHex: art.ticketHex,
              seq: art.makeHeader(DispatchRecordStatusV1.RECORDED).winnerTicket!.orderSequence,
            });
            yield create(SubscribeOutputResponseSchema, {
              dispatchResult: art.makeHeader(DispatchRecordStatusV1.RECORDED),
            });
            yield art.chunks[2]!;
            yield art.fin;
          },
          async ackOutput() {
            return { acked: true } as never;
          },
          // eslint-disable-next-line @typescript-eslint/no-explicit-any
        } as any);
      });

    const baseClient = new TrueOpenClient({
      chainId: CHAIN_ID,
      userAddress: USER_ADDR,
      wallet: privateKeyTypedDataSigner(USER_PRIV),
      signatureChainId: 1n,
      chain,
      hub,
      taskReader,
      ingressTransport: transportForBuilder(BUILDER_0),
      ingressTransportFactory: (uri) => {
        if (uri.includes(BUILDER_1.slice(0, 14))) return transportForBuilder(BUILDER_1);
        if (uri.includes(BUILDER_2.slice(0, 14))) return transportForBuilder(BUILDER_2);
        return transportForBuilder(BUILDER_0);
      },
    });

    // Pre-build Worker/Builder signed fixtures up front so mock openTask doesn't burn client CPU running ECVRF signing!
    const prebuiltBySeq = new Map<
      bigint,
      { readonly taskHash: string; readonly art: ReturnType<typeof buildSignedAttemptAndFrames> }
    >();
    const cachedGenLimits = await hub.getTaskGenerationLimits();
    for (const seq of [0n, 1n, 2n, 5n]) {
      const rawTaskHash = sha256(new TextEncoder().encode(`task-hash:${SESSION_ID}:${seq.toString(10)}`));
      const art = buildSignedAttemptAndFrames({
        orderSeq: seq,
        earliestSubmitHeight: 100n,
        rawTaskHash,
        builderAddr: BUILDER_2,
        builderPriv: BUILDER_2_PRIV,
        words: ['Hello ', 'instant ', `TTFT #${seq.toString(10)}!`],
      });
      prebuiltBySeq.set(seq, { taskHash: hash32Text(rawTaskHash), art });
      currentTaskArtifacts.set(art.taskIdHex, art);
    }

    // Simulate 3-Builder openTask fan-out where all 3 Builders return ack.accepted = true
    baseClient.openTask = async (p: OpenTaskParams): Promise<OpenTaskResult> => {
      const seq = p.orderSequence ?? chainNextSeq;
      if (seq !== chainNextSeq) {
        throw new TrueOpenError(
          'NEXUS_INGRESS',
          'NEXUS_INGRESS_ORDER_STALE',
          `NEXUS_INGRESS_ORDER_STALE: expected order_sequence ${chainNextSeq}, got ${seq}`,
        );
      }
      chainNextSeq = seq + 1n;

      const prebuilt = prebuiltBySeq.get(seq)!;
      const { taskHash, art } = prebuilt;

      const builders: OpenTaskBuilderResult[] = [BUILDER_0, BUILDER_1, BUILDER_2].map((address, i) => ({
        address,
        rank: i + 1,
        serviceEndpoint: `https://nexus-${address.slice(0, 14)}.trueopen.test`,
        tlsPubkeyHash: `0x${'22'.repeat(32)}`,
        ack: {
          taskId: art.taskIdHex,
          sessionId: SESSION_ID,
          accepted: true,
          status: 1,
          reason: '',
        },
      }));

      return {
        taskId: art.taskIdHex,
        sessionId: SESSION_ID,
        accepted: true,
        status: 1,
        reason: '',
        taskHash,
        context: p.context ?? {
          chainId: CHAIN_ID,
          sessionAnchorHeight: 100n,
          builderSetId: 'set-1',
          builderSetHash,
          timeoutBucketVersion: 1n,
          generationLimits: cachedGenLimits,
          latestHeight: 100n,
        },
        feeDenom: 'uusdc',
        orderSequence: seq,
        orderSignedBy: 'wallet',
        maxFee: 50_000n,
        earliestSubmitHeight: 100n,
        orderExpireHeight: 120n,
        endpointsTried: 3,
        builders,
        unresolvedBuilders: [],
        retryParams: { ...p, orderSequence: seq },
      };
    };

    const fastSession = new FastInferenceSession({
      client: baseClient,
      sessionId: SESSION_ID,
      defaultModel: { modelId: DRAW_MODEL_ID, profileVersion: Number(DRAW_PROFILE_VERSION) },
    });

    // 1. Warmup pre-resolves all 3 Builder endpoints and pre-warms drawCache + Builder service keys!
    const warm = await fastSession.warmup();
    expect(warm.builderEndpoints).toHaveLength(3);
    expect(warm.nextOrderSequence).toBe(0n);

    // 2. Task #1: Builder 0 & 1 hang 120s, Builder 2 streams at t=15ms!
    countingCriticalPath = true;
    let firstChunkSeenAtMs = 0;
    const tTask1Start = performance.now();
    const stream1 = fastSession.streamTask({
      order: makeOrderIntent('Explain Groth16'),
      admissionWait: { pollIntervalMs: 5, timeoutMs: 2_000 },
    });

    const events1: OutputStreamEvent[] = [];
    for await (const ev of stream1) {
      if (ev.kind === 'chunk' && firstChunkSeenAtMs === 0) {
        firstChunkSeenAtMs = performance.now();
        // Builders 0 & 1 must ALREADY be aborted before/as the very first chunk yields!
        expect(idleStreamState[BUILDER_0]!.aborted).toBe(true);
        expect(idleStreamState[BUILDER_1]!.aborted).toBe(true);
      }
      events1.push(ev);
    }
    countingCriticalPath = false;

    const tel1 = await stream1.telemetry;
    console.log(
      `[FastInferenceSession Task #1 Metrics] prepMs=${tel1.prepMs}ms, ackMs=${tel1.ackMs}ms, firstChunkMs=${tel1.firstChunkMs}ms, ttftFromAckMs=${tel1.ttftFromAckMs}ms, finMs=${tel1.finMs}ms, winningBuilder=${tel1.winningBuilder}`,
    );
    expect(tel1.winningBuilder).toBe(BUILDER_2);
    expect(tel1.buildersFannedOut).toBe(3);
    expect(tel1.firstChunkMs).toBeLessThan(50);
    expect(firstChunkSeenAtMs - tTask1Start).toBeLessThan(50);
    // 0 Builder VRF / epoch / Builder service-key RPCs on the TTFT critical path!
    expect(rpcReadsDuringStream).toBe(0);
    expect(
      events1
        .filter((e): e is Extract<OutputStreamEvent, { kind: 'chunk' }> => e.kind === 'chunk')
        .map((e) => e.text)
        .join(''),
    ).toBe('Hello instant TTFT #0!');

    // 3. Task #2: Steady-state zero-RTT order prep -> prepMs == 0ms!
    const res2 = await fastSession.runTask({
      order: makeOrderIntent('Follow-up question'),
      admissionWait: { pollIntervalMs: 5, timeoutMs: 2_000 },
    });
    expect(res2.text).toBe('Hello instant TTFT #1!');
    expect(res2.orderSequence).toBe(1n);
    expect(res2.telemetry.seqCached).toBe(true);
    expect(res2.telemetry.prepMs).toBe(0);
    expect(res2.telemetry.firstChunkMs).toBeLessThan(50);

    // 4. Task #3: Simulate external sequence jump (chainNextSeq jumps from 2n -> 5n) -> automatic 1-RTT resync!
    chainNextSeq = 5n;
    const res3 = await fastSession.runTask({
      order: makeOrderIntent('Resync sequence test'),
      admissionWait: { pollIntervalMs: 5, timeoutMs: 2_000 },
    });
    expect(res3.orderSequence).toBe(5n);
    expect(res3.telemetry.resyncedSequence).toBe(true);
    expect(res3.text).toBe('Hello instant TTFT #5!');
  });
});

describe('TrueOpenClient.streamOutput Seamless NEXUS_OUTPUT_EXPIRED Fallback', () => {
  it('recovers seamlessly via fetchTaskOutput when SubscribeOutput throws NEXUS_OUTPUT_EXPIRED (including reset on unconfirmed prerecord prefix)', async () => {
    const taskId = deriveTaskId(SESSION_ID, 0n);
    const rawTaskHash = new Uint8Array(32).fill(0xcd);
    const taskHashHex = hash32Text(rawTaskHash);
    const ticketBytes = new Uint8Array(32).fill(0x77);
    const ticketHex = hash32Text(ticketBytes);

    const enc = new TextEncoder();
    const chunkTexts = ['Verified ', 'terminal ', 'fallback!'];
    const chunkBytesList = chunkTexts.map((t) => enc.encode(t));
    const fullBytes = enc.encode(chunkTexts.join(''));
    const committedRootBytes = outputMmrRoot(chunkBytesList);
    const committedRootHex = hash32Text(committedRootBytes);

    const storedFinSig = sign(
      outputFinSigningDigest({
        chainId: CHAIN_ID,
        taskHash: rawTaskHash,
        dispatchTicketHash: ticketBytes,
        finalSeq: 2n,
        outputMmrRoot: committedRootBytes,
        finishReason: FinishReasonV1.EOS_TOKEN,
      }),
      WORKER_PRIV,
    );

    const receipt: InferReceiptView = {
      taskId,
      winnerWorker: WORKER,
      inferReceiptHash: `0x${'ee'.repeat(32)}`,
      outputHash: committedRootHex,
      outputSizeBytes: BigInt(fullBytes.length),
      outputLeafCount: 3n,
      generatedTokenCount: 3n,
    };

    const reader: OutputTaskReader = {
      async queryTask(tid: string): Promise<ChainTaskSnapshot> {
        return {
          view: 'terminal',
          taskId: tid,
          terminalPhase: 'SETTLED',
          acceptedTaskHash: taskHashHex,
          acceptedInputHash: `0x${'aa'.repeat(32)}`,
          winnerWorker: WORKER,
          dispatchTicketHash: ticketHex,
          modelId: DRAW_MODEL_ID,
          profileVersion: DRAW_PROFILE_VERSION,
          orderSequence: 0n,
        };
      },
      async queryInferReceipt(): Promise<InferReceiptView> {
        return receipt;
      },
    };

    let subscribeCalls = 0;
    let fetchCalls = 0;

    const transport = createRouterTransport(({ service }) => {
      service(IngressAPI, {
        // eslint-disable-next-line require-yield
        async *subscribeOutput() {
          subscribeCalls++;
          throw new ConnectError(
            'NEXUS_OUTPUT_EXPIRED: live dispatch attempt expired after terminal settlement',
            Code.FailedPrecondition,
          );
        },
        getTaskDataMetadata(req: GetTaskDataMetadataRequest) {
          return {
            metadata: {
              objectRef: req.objectRef,
              sizeBytes: BigInt(fullBytes.length),
              mediaType: 'text/plain; charset=utf-8',
              chunkLengths: chunkBytesList.map((c) => c.length),
              outputLeafCount: 3n,
              fin: {
                finalSeq: 2n,
                outputMmrRoot: committedRootBytes,
                finishReason: FinishReasonV1.EOS_TOKEN,
                workerSignature: storedFinSig,
                dispatchTicketHash: ticketBytes,
              },
            },
            retainUntilHeight: 1000n,
          };
        },
        async *fetchTaskData(req: FetchTaskDataRequest) {
          fetchCalls++;
          const size = BigInt(fullBytes.length);
          const range = req.range ?? { offset: 0n, length: size };
          yield {
            frame: {
              case: 'header' as const,
              value: {
                objectRef: req.objectRef,
                totalSizeBytes: size,
                mediaType: 'text/plain; charset=utf-8',
                servedRange: range,
              },
            },
          };
          yield {
            frame: {
              case: 'chunk' as const,
              value: {
                offset: range.offset,
                data: fullBytes.subarray(Number(range.offset), Number(range.offset + range.length)),
                eof: true,
              },
            },
          };
        },
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
      } as any);
    });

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
      ingressTransport: transport,
      taskReader: reader,
      hub: {
        getLatestHeight: async () => 500n,
        getCurrentServiceKey: async (pt: string, addr: string): Promise<ServiceKeyBinding> => ({
          participantType: pt,
          operatorAddress: addr,
          serviceAddress: addr,
          servicePubKey: secp256k1PublicKey(WORKER_PRIV),
          status: 'ACTIVE',
          serviceAuthorizationNonce: 1n,
        }),
      } as never,
    });

    // Case 1: Arriving after super-fast task finished on chain -> recovers immediately on 1st attempt!
    const recoveredEvents: OutputStreamEvent[] = [];
    for await (const ev of client.streamOutput({
      sessionId: SESSION_ID,
      taskId,
      builderAddress: BUILDER_0,
    })) {
      recoveredEvents.push(ev);
    }

    expect(subscribeCalls).toBe(1);
    expect(fetchCalls).toBe(1);
    expect(recoveredEvents).toHaveLength(4); // 3 verified chunks + 1 attested fin
    const chunks = recoveredEvents.filter(
      (e): e is Extract<OutputStreamEvent, { kind: 'chunk' }> => e.kind === 'chunk',
    );
    expect(chunks.map((c) => c.text).join('')).toBe('Verified terminal fallback!');
    expect(chunks.every((c) => c.recorded === true)).toBe(true);
    expect(recoveredEvents.at(-1)).toEqual({
      kind: 'fin',
      attested: true,
      finishReason: FinishReasonV1.EOS_TOKEN,
      recorded: true,
    });

    // Case 2: beforeRecord stream yields 1 provisional chunk (recorded: false) then encounters NEXUS_OUTPUT_EXPIRED -> emits 'reset' + full attested output!
    const draw = drawChain();
    seedDrawChain(
      draw,
      { chainId: CHAIN_ID, sessionId: RAW_SESSION, orderSequence: 0n, earliestSubmitHeight: 100n },
      EPOCH_SEED,
      { builder: BUILDER_0, snapshotId: SNAPSHOT_ID, operator: WORKER, slot: 1, slotVersion: 1n },
    );
    const provisionalArt = buildSignedAttemptAndFrames({
      orderSeq: 0n,
      earliestSubmitHeight: 100n,
      rawTaskHash,
      builderAddr: BUILDER_0,
      builderPriv: BUILDER_0_PRIV,
      words: ['Provisional ', 'prefix'],
    });

    const prerecordTransport = createRouterTransport(({ service }) => {
      service(IngressAPI, {
        async *subscribeOutput() {
          yield create(SubscribeOutputResponseSchema, {
            dispatchResult: provisionalArt.makeHeader(DispatchRecordStatusV1.PENDING),
          });
          yield provisionalArt.chunks[0]!;
          throw new ConnectError('NEXUS_OUTPUT_EXPIRED: attempt expired', Code.FailedPrecondition);
        },
        getTaskDataMetadata(req: GetTaskDataMetadataRequest) {
          return {
            metadata: {
              objectRef: req.objectRef,
              sizeBytes: BigInt(fullBytes.length),
              mediaType: 'text/plain; charset=utf-8',
              chunkLengths: chunkBytesList.map((c) => c.length),
              outputLeafCount: 3n,
              fin: {
                finalSeq: 2n,
                outputMmrRoot: committedRootBytes,
                finishReason: FinishReasonV1.EOS_TOKEN,
                workerSignature: storedFinSig,
                dispatchTicketHash: ticketBytes,
              },
            },
            retainUntilHeight: 1000n,
          };
        },
        async *fetchTaskData(req: FetchTaskDataRequest) {
          const size = BigInt(fullBytes.length);
          const range = req.range ?? { offset: 0n, length: size };
          yield {
            frame: {
              case: 'header' as const,
              value: {
                objectRef: req.objectRef,
                totalSizeBytes: size,
                mediaType: 'text/plain; charset=utf-8',
                servedRange: range,
              },
            },
          };
          yield {
            frame: {
              case: 'chunk' as const,
              value: {
                offset: range.offset,
                data: fullBytes.subarray(Number(range.offset), Number(range.offset + range.length)),
                eof: true,
              },
            },
          };
        },
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
      } as any);
    });

    const prerecordClient = new TrueOpenClient({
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
      ingressTransport: prerecordTransport,
      taskReader: reader,
      hub: {
        getLatestHeight: async () => 500n,
        getEpochLengthBlocks: () => draw.reader.getEpochLengthBlocks(),
        getBeacon: (h: bigint) => draw.reader.getBeacon(h),
        getBuilderVrfKey: (b: string) => draw.reader.getBuilderVrfKey(b),
        getCandidatePoolSnapshot: (id: string) => draw.reader.getCandidatePoolSnapshot(id),
        getCandidatePoolSnapshotMember: (id: string, op: string, mid: string, ver: bigint) =>
          draw.reader.getCandidatePoolSnapshotMember(id, op, mid, ver),
        getCurrentServiceKey: async (pt: string, addr: string): Promise<ServiceKeyBinding> => ({
          participantType: pt,
          operatorAddress: addr,
          serviceAddress: addr,
          servicePubKey: SERVICE_PUBKEYS[addr]!,
          status: 'ACTIVE',
          serviceAuthorizationNonce: 1n,
        }),
      } as never,
    });

    const prerecordEvents: OutputStreamEvent[] = [];
    for await (const ev of prerecordClient.streamOutput({
      sessionId: SESSION_ID,
      taskId,
      beforeRecord: {
        taskHash: taskHashHex,
        builders: [{ address: BUILDER_0 }],
        earliestSubmitHeight: 100n,
        orderSequence: 0n,
        modelId: DRAW_MODEL_ID,
        profileVersion: DRAW_PROFILE_VERSION,
      },
    })) {
      prerecordEvents.push(ev);
    }

    expect(prerecordEvents.map((e) => e.kind)).toEqual(['chunk', 'reset', 'chunk', 'chunk', 'chunk', 'fin']);
    expect(prerecordEvents[0]).toMatchObject({ kind: 'chunk', text: 'Provisional ', recorded: false });
    const afterResetText = prerecordEvents
      .slice(2)
      .filter((e): e is Extract<OutputStreamEvent, { kind: 'chunk' }> => e.kind === 'chunk')
      .map((e) => e.text)
      .join('');
    expect(afterResetText).toBe('Verified terminal fallback!');
    expect(prerecordEvents.at(-1)).toEqual({
      kind: 'fin',
      attested: true,
      finishReason: FinishReasonV1.EOS_TOKEN,
      recorded: true,
    });
  });
});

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
          modelId: DRAW_MODEL_ID,
          profileVersion: DRAW_PROFILE_VERSION,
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
      defaultModel: { modelId: DRAW_MODEL_ID, profileVersion: Number(DRAW_PROFILE_VERSION) },
      metadataTtlMs: 40,
      builderClientFactory: () => makeMockStreamClient(textByTask),
    });

    await fastSession.warmup();
    expect(sessionQueries).toBe(1);

    // Trigger a stale session/boundBuilder rejection while cache is warm -> invalidates cache, re-queries session, and succeeds on 1 retry!
    simulateStaleMetadataFailureOnce = true;
    const recovered = await fastSession.runTask({ order: makeOrderIntent('after takeover') });
    expect(openAttempts).toBe(2);
    expect(sessionQueries).toBeGreaterThanOrEqual(2);
    expect(recovered.orderSequence).toBe(0n);
    expect(recovered.text).toBe(`reply-0-${BUILDER_1.slice(-4)}`);

    // Wait past metadataTtlMs (40ms) and confirm warmup/prep re-reads fresh session state.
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
      // Echo p.context back verbatim (same latestHeight), just like TrueOpenClient.openTask does!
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

    // Issue rapid tasks every 30ms (< heightTtlMs = 80ms). Under the old `>=` bug, each call reset
    // `cachedHeight.atMs = Date.now()` so background refresh NEVER fired. Now age strictly advances!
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

    // 4 concurrent runTask calls on the same FastInferenceSession -> strictly serialized 0n, 1n, 2n, 3n!
    const results = await Promise.all([
      fastSession.runTask({ order: makeOrderIntent('c0'), idempotencyKey: 'explicit-idem-0' }),
      fastSession.runTask({ order: makeOrderIntent('c1') }),
      fastSession.runTask({ order: makeOrderIntent('c2') }),
      fastSession.runTask({ order: makeOrderIntent('c3') }),
    ]);

    expect(submittedSeqs).toEqual([0n, 1n, 2n, 3n]);
    expect(results.map((r) => r.orderSequence)).toEqual([0n, 1n, 2n, 3n]);
    expect(fastSession.peekNextOrderSequence).toBe(4n);

    // [S-8] Retrying explicit-idem-0 without orderSequence reuses 0n instead of advancing to 4n!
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
