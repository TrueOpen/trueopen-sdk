import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { createServer as createHttpsServer } from 'node:https';
import { createSecureServer as createHttp2SecureServer } from 'node:http2';
import type { ServerHttp2Session } from 'node:http2';
import type { AddressInfo } from 'node:net';
import type { TLSSocket } from 'node:tls';
import { create } from '@bufbuild/protobuf';
import { createRouterTransport } from '@connectrpc/connect';
import { connectNodeAdapter } from '@connectrpc/connect-node';
import { secp256k1 } from '@noble/curves/secp256k1';
import { TrueOpenClient } from '../../src/client';
import type { AssistantTurnEvent, OutputStreamEvent, OutputStreamSource, OutputTaskReader } from '../../src/client';
import { FastInferenceSession } from '../../src/fast-session';
import { IngressAPI, SubscribeOutputResponseSchema } from '../../src/gen/nexus/v1/ingress_pb.js';
import type { SubscribeOutputResponse } from '../../src/gen/nexus/v1/ingress_pb.js';
import { DispatchResultHeaderV1Schema } from '../../src/gen/nexus/v1/dispatch_pb.js';
import { DispatchAcceptV1Schema, DispatchRecordStatusV1, DispatchTicketV1Schema } from '../../src/gen/task/v1/dispatch_pb.js';
import { dispatchAcceptDigest, dispatchResultHeaderDigest, dispatchTicketDigest } from '../../src/output/dispatch-proof';
import { OUTPUT_MMR_DOMAIN, outputChunkSigningDigest, outputFinSigningDigest } from '../../src/output/output-commitment';
import { mmrPrefixRoot } from '../../src/codec/mmr';
import { hash32Text } from '../../src/codec/hash32';
import { TrueOpenError } from '../../src/errors/errors';
import { ethSecp256k1Address } from '../../src/signer/eth-secp256k1';
import { privateKeyTypedDataSigner } from '../../src/signer/typed-data-signer';
import { deriveTaskId } from '../../src/order/order-signing';
import { defaultGenerationParams } from '../../src/order/task-order-input';
import { DEADLINE_LATENCY_CLASS, TASK_TYPE } from '../../src/order/task-order';
import { nexusIngressTransport, prewarmNexusConnections } from '../../src/transport/nexus-tls';
import { IngressClient } from '../../src/transport/ingress-client';
import { fromHex } from '../../src/util/bytes';
import { DRAW_MODEL_ID, DRAW_PROFILE_VERSION, DRAW_VRF_SEED, drawChain, drawTicketFields, seedDrawChain } from '../helpers/dispatch-draw-fixture';
import type { DrawOrder } from '../helpers/dispatch-draw-fixture';

const CERT = readFileSync(new URL('../helpers/tls/cert.pem', import.meta.url));
const KEY = readFileSync(new URL('../helpers/tls/key.pem', import.meta.url));
const EXPECTED_HASH = `0x${readFileSync(new URL('../helpers/tls/pubkey_sha256.txt', import.meta.url), 'utf8').trim()}`;

const CHAIN_ID = 'trueopen-devnet-1';
const rawSession = new Uint8Array(32).fill(0xd1);
const rawTaskHash = new Uint8Array(32).fill(0xc1);
const SESSION = hash32Text(rawSession);
const ORDER: DrawOrder = { chainId: CHAIN_ID, sessionId: rawSession, orderSequence: 1n, earliestSubmitHeight: 100n };
const TASK = deriveTaskId(SESSION, ORDER.orderSequence);
const rawTask = fromHex(TASK.slice(2));
const EPOCH_SEED = new Uint8Array(32).fill(0x5e);
const SNAPSHOT = new Uint8Array(32).fill(9);
const TASK_HASH = hash32Text(rawTaskHash);
const priv = (b: number): Uint8Array => new Uint8Array(32).fill(b);
const pub = (k: Uint8Array): Uint8Array => secp256k1.getPublicKey(k, true);
const BUILDER_PRIV = priv(0x11);
const WORKER_PRIV = priv(0x22);
const WALLET_PRIV = priv(0x55);
const BUILDER = ethSecp256k1Address(pub(BUILDER_PRIV), 'trueopen');
const WORKER = ethSecp256k1Address(pub(WORKER_PRIV), 'trueopen');
const sign = (digest: Uint8Array, key: Uint8Array): Uint8Array => secp256k1.sign(digest, key).toCompactRawBytes();
const H2_POLICY = { shareConnections: true, preferHttp2: true, allowPrivateAddresses: true } as const;

/** A pre-record (not yet on chain) dispatch: signed header, three signed chunks, a signed Fin, and a client whose chain reads are counted. */
function prerecordFixture() {
  const h32 = (b: number): Uint8Array => new Uint8Array(32).fill(b);
  const target = { candidatePoolSnapshotId: SNAPSHOT, slot: 1, slotVersion: 1n, operatorAddress: WORKER };
  const ticket = create(DispatchTicketV1Schema, {
    schemaVersion: 1,
    chainId: CHAIN_ID,
    taskId: rawTask,
    taskHash: rawTaskHash,
    sessionId: rawSession,
    orderSequence: 1n,
    builderAddress: BUILDER,
    candidatePoolSnapshotId: SNAPSHOT,
    ...drawTicketFields(ORDER, EPOCH_SEED, DRAW_VRF_SEED),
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
  ticket.builderServiceSignature = sign(dispatchTicketDigest(ticket), BUILDER_PRIV);
  const ticketHash = dispatchTicketDigest(ticket);
  const accept = create(DispatchAcceptV1Schema, {
    schemaVersion: 1,
    chainId: CHAIN_ID,
    taskId: rawTask,
    taskHash: rawTaskHash,
    dispatchTicketHash: ticketHash,
    member: target,
    serviceAuthorizationNonce: 1n,
  });
  accept.serviceSignature = sign(dispatchAcceptDigest(accept), WORKER_PRIV);
  const header = create(DispatchResultHeaderV1Schema, {
    taskId: rawTask,
    winnerTicket: ticket,
    accept,
    recordStatus: DispatchRecordStatusV1.PENDING,
    serviceAuthorizationNonce: 1n,
  });
  header.builderServiceSignature = sign(dispatchResultHeaderDigest(header), BUILDER_PRIV);

  const words = ['<think>reason</think>', 'Hello ', 'world!'];
  const texts = words.map((w) => new TextEncoder().encode(w));
  const chunks = texts.map((text, i): SubscribeOutputResponse => {
    const seq = BigInt(i);
    const mmrRoot = mmrPrefixRoot(OUTPUT_MMR_DOMAIN, texts, i + 1);
    const workerSignature = sign(
      outputChunkSigningDigest({ chainId: CHAIN_ID, taskHash: rawTaskHash, dispatchTicketHash: ticketHash, seq, mmrRoot }),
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
          cumulativeGeneratedTokens: BigInt((i + 1) * 3),
        },
      },
    } as unknown as SubscribeOutputResponse;
  });
  const finalSeq = BigInt(texts.length - 1);
  const outputMmrRoot = mmrPrefixRoot(OUTPUT_MMR_DOMAIN, texts, texts.length);
  const finSig = sign(
    outputFinSigningDigest({
      chainId: CHAIN_ID,
      taskHash: rawTaskHash,
      dispatchTicketHash: ticketHash,
      finalSeq,
      outputMmrRoot,
      finishReason: 1,
    }),
    WORKER_PRIV,
  );
  const fin = {
    frame: {
      case: 'fin',
      value: { finalSeq, outputMmrRoot, dispatchTicketHash: ticketHash, finishReason: 1, workerSignature: finSig },
    },
  } as unknown as SubscribeOutputResponse;

  const reads = { task: 0, receipt: 0 };
  const reader: OutputTaskReader = {
    async queryTask() {
      reads.task++;
      throw new TrueOpenError('CHAIN_REJECT', 'CHAIN_QUERY_NOT_FOUND', 'not on chain yet');
    },
    async queryInferReceipt() {
      reads.receipt++;
      return undefined;
    },
  };

  const draw = drawChain();
  seedDrawChain(draw, ORDER, EPOCH_SEED, { builder: BUILDER, snapshotId: SNAPSHOT, operator: WORKER, slot: 1, slotVersion: 1n });
  const keys: Record<string, Uint8Array> = { [BUILDER]: pub(BUILDER_PRIV), [WORKER]: pub(WORKER_PRIV) };
  const hub = {
    getEpochLengthBlocks: () => draw.reader.getEpochLengthBlocks(),
    getBeacon: (height: bigint) => draw.reader.getBeacon(height),
    getBuilderVrfKey: (builder: string) => draw.reader.getBuilderVrfKey(builder),
    getCandidatePoolSnapshot: (id: string) => draw.reader.getCandidatePoolSnapshot(id),
    getCandidatePoolSnapshotMember: (id: string, op: string, mid: string, ver: bigint) =>
      draw.reader.getCandidatePoolSnapshotMember(id, op, mid, ver),
    getLatestHeight: async () => 500n,
    async getCurrentServiceKey(pt: string, addr: string) {
      return {
        participantType: pt,
        operatorAddress: addr,
        serviceAddress: addr,
        servicePubKey: keys[addr]!,
        status: 'ACTIVE' as const,
        serviceAuthorizationNonce: 1n,
      };
    },
    async getProfile() {
      return {
        modelId: DRAW_MODEL_ID,
        profileVersion: BigInt(DRAW_PROFILE_VERSION),
        runtimeClass: 'LLM_DECODE_V1',
        toolCallParser: { name: 'hermes', version: 1 },
        reasoningParser: { name: 'qwen3', version: 1 },
        pricing: { minOrderValue: 0n, verifyRatioBps: 0n },
      };
    },
  };

  const client = new TrueOpenClient({
    chainId: CHAIN_ID,
    userAddress: ethSecp256k1Address(pub(WALLET_PRIV), 'trueopen'),
    wallet: privateKeyTypedDataSigner(WALLET_PRIV),
    signatureChainId: 424242n,
    chain: {
      querySession: async () => { throw new Error('unused'); },
      querySessionNonce: async () => ({ nextSessionNonce: 0n }),
      createSession: async () => { throw new Error('unused'); },
      cancelOrder: async () => { throw new Error('unused'); },
      updateSessionKey: async () => { throw new Error('unused'); },
    },
    ingressTransport: createRouterTransport(() => {}),
    taskReader: reader,
    hub: hub as never,
  });
  return { header, chunks, fin, reads, client };
}


// Node 18's server.close() keeps waiting on idle HTTP/1.1 keep-alive sockets (Node 19 started
// closing them), and an Http2SecureServer with allowHTTP1 has no closeAllConnections(). Destroy
// every TLS socket a server accepted so its close() completes on every Node the SDK supports.
function trackTlsSockets(server: { on(event: 'secureConnection', listener: (socket: TLSSocket) => void): unknown }): () => void {
  const sockets = new Set<TLSSocket>();
  server.on('secureConnection', (socket) => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
  });
  return () => {
    for (const socket of sockets) socket.destroy();
  };
}
describe('D1 SDK enhancements: pre-record unrecorded Fin, deferred receipt assistantTurn, concurrent openOrder, and adaptive H2/H1 Nexus transport', () => {
  it('1) streamOutput({ beforeRecord: { allowUnrecordedFin: true } }) & assistantTurn({ deferReceiptConfirmation: true }) complete immediately with Worker-signed Fin and cumulativeGeneratedTokens (0 chain queries)', async () => {
    const { header, chunks, fin, reads, client } = prerecordFixture();
    const source: OutputStreamSource = {
      id: BUILDER,
      ingress: {
        async *subscribeOutput() {
          yield create(SubscribeOutputResponseSchema, { dispatchResult: header });
          for (const c of chunks) yield c;
          yield fin;
        },
        async ackOutput() {
          return { acked: true } as never;
        },
      } as unknown as OutputStreamSource['ingress'],
    };


    const turnEvents: AssistantTurnEvent[] = [];
    for await (const ev of client.assistantTurn({
      sessionId: SESSION,
      taskId: TASK,
      sources: [source],
      beforeRecord: {
        taskHash: TASK_HASH,
        builders: [{ address: BUILDER }],
        earliestSubmitHeight: ORDER.earliestSubmitHeight,
        orderSequence: ORDER.orderSequence,
        modelId: DRAW_MODEL_ID,
        profileVersion: DRAW_PROFILE_VERSION,
      },
      deferReceiptConfirmation: true,
    })) {
      turnEvents.push(ev);
    }

    // Completed with 0 taskReader queries (neither QueryTask nor QueryInferReceipt blocked TTFT or [DONE])!
    expect(reads.task).toBe(0);
    expect(reads.receipt).toBe(0);
    const confirmed = turnEvents.find((e): e is Extract<AssistantTurnEvent, { kind: 'confirmed' }> => e.kind === 'confirmed');
    expect(confirmed).toBeDefined();
    expect(confirmed?.pendingOnChain).toBe(true);
    expect(confirmed?.generatedTokens).toBe(9);
    expect(confirmed?.message.reasoningContent).toBe('reason');
    expect(confirmed?.message.content).toBe('Hello world!');
    expect(confirmed?.message.finishReason).toBe(1);

    // Direct streamOutput check
    const rawEvents: OutputStreamEvent[] = [];
    for await (const ev of client.streamOutput({
      sessionId: SESSION,
      taskId: TASK,
      sources: [source],
      beforeRecord: {
        taskHash: TASK_HASH,
        builders: [{ address: BUILDER }],
        earliestSubmitHeight: ORDER.earliestSubmitHeight,
        orderSequence: ORDER.orderSequence,
        modelId: DRAW_MODEL_ID,
        profileVersion: DRAW_PROFILE_VERSION,
        allowUnrecordedFin: true,
      },
    })) {
      rawEvents.push(ev);
    }
    expect(rawEvents.at(-1)).toEqual({ kind: 'fin', attested: true, finishReason: 1, recorded: false });
  });

  it('2) FastInferenceSession.openOrder allocates strictly sequential non-overlapping order_sequence values across 8 concurrent orders on 1 session with 0 steady-state chain reads', async () => {
    let sessionReads = 0;
    let heightReads = 0;
    const seenSequences: bigint[] = [];
    const userAddr = ethSecp256k1Address(pub(WALLET_PRIV), 'trueopen');

    const transport = createRouterTransport(({ service }) => {
      service(IngressAPI, {
        async openTask() {
          await new Promise((r) => setTimeout(r, 2));
          return { taskId: '', accepted: true, reason: '', sessionId: SESSION, status: 1 };
        },
      } as never);
    });

    class ClassBasedChain {
      #owner = userAddr;
      async querySession() {
        sessionReads++;
        return {
          sessionId: SESSION,
          owner: this.#owner,
          boundBuilder: BUILDER,
          status: 'ACTIVE',
          nextExpectedSequence: 0n,
          openPendingCount: 0n,
          lastActiveHeight: 100n,
          sessionKeyExpiryHeight: 0n,
          sessionKeySpendCap: '0',
          sessionKeySpent: '0',
          sessionKeySetHeight: 0n,
        } as never;
      }
      async querySessionNonce() {
        return { nextSessionNonce: 0n };
      }
      async createSession(): Promise<never> {
        throw new Error('unused');
      }
      async cancelOrder(): Promise<never> {
        throw new Error('unused');
      }
      async updateSessionKey(): Promise<never> {
        throw new Error('unused');
      }
    }

    class ClassBasedHub {
      #denom = 'uusdc';
      async getLatestHeight() {
        heightReads++;
        return 1000n;
      }
      async getBuilderSetAtHeight() {
        return {
          builderSetId: 'set-1',
          builderSetVersion: 1n,
          effectiveHeight: 1n,
          builders: BUILDER,
          setHash: hash32Text(new Uint8Array(32).fill(0x15)),
        };
      }
      async getParameterBucket(kind: string) {
        return {
          bucketKind: kind,
          bucketKey: 'default',
          version: 1n,
          currentVersion: 1n,
          effectiveHeight: 0n,
          timeoutEntries: [],
        };
      }
      async getTaskGenerationLimits() {
        return {
          maxOutputTokens: 131072n,
          topKMax: 1000n,
          stopSequenceMaxItems: 16n,
          stopSequenceMaxBytesEach: 128n,
          stopSequenceMaxTotalBytes: 1024n,
          stopTokenMaxItems: 64n,
        };
      }
      async getBusinessDenom() {
        return this.#denom;
      }
      async getProfile() {
        return {
          pricing: { minOrderValue: 0n, verifyRatioBps: 0n, initialOutputPrice: 0n },
        };
      }
      async getServiceDescriptor(addr: string) {
        return {
          participantType: 'PARTICIPANT_TYPE_BUILDER',
          participantId: addr,
          descriptorVersion: 1n,
          endpoints: [{ endpointKind: 'SERVICE_ENDPOINT_KIND_NEXUS_GRPC', uri: `https://${addr}:8443`, tlsPubkeyHash: EXPECTED_HASH }],
          descriptorHash: hash32Text(new Uint8Array(32).fill(0xaa)),
          updatedHeight: 1n,
        };
      }
    }

    const client = new TrueOpenClient({
      chainId: CHAIN_ID,
      userAddress: userAddr,
      wallet: privateKeyTypedDataSigner(WALLET_PRIV),
      signatureChainId: 424242n,
      feeDenom: 'uusdc',
      chainReadCache: true,
      chain: new ClassBasedChain(),
      hub: new ClassBasedHub() as never,
      ingressTransport: transport,
      ingressTransportFactory: (endpoint: string) => {
        if (!/^https?:\/\//.test(endpoint)) {
          throw new TrueOpenError('SDK_LOCAL', 'NEXUS_ENDPOINT_SCHEME_UNSUPPORTED', `nexus endpoint "${endpoint}" is not an http(s) or grpc(s) uri`);
        }
        return transport;
      },
    });

    const fast = new FastInferenceSession({
      client,
      sessionId: SESSION,
      defaultModel: { modelId: DRAW_MODEL_ID, profileVersion: Number(DRAW_PROFILE_VERSION) },
      heightTtlMs: 10_000,
      maxStaleHeightMs: 30_000,
    });
    await fast.warmup();
    const readsAfterWarmup = sessionReads + heightReads;

    const results = await Promise.all(
      Array.from({ length: 8 }, (_, idx) =>
        fast.openOrder({
          idempotencyKey: `conc-${idx}`,
          order: {
            modelId: DRAW_MODEL_ID,
            profileVersion: Number(DRAW_PROFILE_VERSION),
            taskType: TASK_TYPE.CHAT,
            payload: new TextEncoder().encode(`hello-${idx}`),
            inputBucket: 1,
            outputBudgetBucket: 1,
            generationParams: defaultGenerationParams(64n, 10_000n),
            amounts: {
              priceBid: { atomicUnits: '100000' },
              maxFee: { atomicUnits: '1000' },
              assignmentPriorityFee: { atomicUnits: '0' },
              txFeeReserve: { atomicUnits: '0' },
            },
            earliestSubmitHeight: 0n,
            orderExpireHeight: 1n,
            latencyClass: DEADLINE_LATENCY_CLASS.STANDARD,
          },
          orderWindow: { earliestSubmitBlocks: 0n, orderExpireBlocks: 60n },
        }),
      ),
    );

    for (const r of results) {
      expect(r.seqCached).toBe(true);
      expect(r.prepMs).toBe(0);
      seenSequences.push(r.openResult.orderSequence);
    }
    expect(seenSequences).toEqual([0n, 1n, 2n, 3n, 4n, 5n, 6n, 7n]);
    expect(new Set(results.map((r) => r.openResult.taskId)).size).toBe(8);
    expect(sessionReads + heightReads).toBe(readsAfterWarmup);
  });

  it('3) nexusIngressTransport + prewarmNexusConnections multiplexes over HTTP/2 when peer offers h2 ALPN and falls back cleanly to pooled HTTP/1.1 Keep-Alive when peer only speaks HTTP/1.1', async () => {
    // (a) HTTP/2 ALPN server
    let h2TlsConnections = 0;
    const seenH2Versions = new Set<string>();
    const h2Adapter = connectNodeAdapter({
      routes(router) {
        router.service(IngressAPI, {
          async getTaskStatus(req: { taskId: string }) {
            return { taskId: req.taskId, state: 'PENDING' } as never;
          },
        } as never);
      },
    });
    const h2Sessions = new Set<ServerHttp2Session>();
    const h2Server = createHttp2SecureServer({ key: KEY, cert: CERT, allowHTTP1: true }, (req, res) => {
      seenH2Versions.add(req.httpVersion);
      if (req.url === '/healthz') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end('{"status":"ok"}');
        return;
      }
      h2Adapter(req, res);
    });
    h2Server.on('session', (s) => {
      h2Sessions.add(s);
      s.on('close', () => h2Sessions.delete(s));
    });
    h2Server.on('secureConnection', () => {
      h2TlsConnections++;
    });
    const destroyH2Sockets = trackTlsSockets(h2Server);
    await new Promise<void>((r) => h2Server.listen(0, '127.0.0.1', r));
    const h2Port = (h2Server.address() as AddressInfo).port;
    const h2Uri = `https://127.0.0.1:${h2Port}`;

    // (b) HTTP/1.1-only server (no h2 ALPN)
    let h1TlsConnections = 0;
    const h1Adapter = connectNodeAdapter({
      routes(router) {
        router.service(IngressAPI, {
          async getTaskStatus(req: { taskId: string }) {
            return { taskId: req.taskId, state: 'PENDING' } as never;
          },
        } as never);
      },
    });
    const h1Server = createHttpsServer({ key: KEY, cert: CERT }, (req, res) => {
      if (req.url === '/healthz') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end('{"status":"ok"}');
        return;
      }
      h1Adapter(req, res);
    });
    h1Server.on('secureConnection', () => {
      h1TlsConnections++;
    });
    await new Promise<void>((r) => h1Server.listen(0, '127.0.0.1', r));
    const h1Port = (h1Server.address() as AddressInfo).port;
    const h1Uri = `https://127.0.0.1:${h1Port}`;

    try {
      // Prewarm HTTP/2 peer -> probe + 1 persistent HTTP/2 session; 6 concurrent RPCs multiplex on that 1 session!
      const warmedH2 = await prewarmNexusConnections(h2Uri, EXPECTED_HASH, { connections: 2, ...H2_POLICY });
      expect(warmedH2).toBe(2);
      const connsAfterH2Prewarm = h2TlsConnections;
      await Promise.all(
        Array.from({ length: 6 }, (_, i) =>
          new IngressClient(nexusIngressTransport(h2Uri, EXPECTED_HASH, H2_POLICY)).getTaskStatus(SESSION, deriveTaskId(SESSION, BigInt(i))),
        ),
      );
      expect(seenH2Versions.has('2.0')).toBe(true);
      expect(h2TlsConnections).toBe(connsAfterH2Prewarm);

      // D1-10: without an explicit preferHttp2 the transport is the baseline HTTP/1.1 one, even
      // against a peer that offers h2.
      seenH2Versions.clear();
      const viaDefault = await new IngressClient(
        nexusIngressTransport(h2Uri, EXPECTED_HASH, { allowPrivateAddresses: true }),
      ).getTaskStatus(SESSION, deriveTaskId(SESSION, 99n));
      expect(viaDefault.state).toBe('PENDING');
      expect([...seenH2Versions]).toEqual(['1.1']);
      expect(await prewarmNexusConnections(h2Uri, EXPECTED_HASH, { connections: 1, allowPrivateAddresses: true })).toBe(1);
      expect([...seenH2Versions]).toEqual(['1.1']);

      // HTTP/1.1-only peer -> ALPN detects HTTP/1.1, reuses preconnected TLS socket across sequential RPCs with 0 disconnects!
      for (let i = 0; i < 4; i++) {
        const res = await new IngressClient(nexusIngressTransport(h1Uri, EXPECTED_HASH, H2_POLICY)).getTaskStatus(
          SESSION,
          deriveTaskId(SESSION, BigInt(i)),
        );
        expect(res.state).toBe('PENDING');
      }
      expect(h1TlsConnections).toBe(1);
    } finally {
      for (const s of h2Sessions) s.destroy();
      h1Server.closeAllConnections?.();
      destroyH2Sockets();
      await new Promise<void>((r) => h2Server.close(() => r()));
      await new Promise<void>((r) => h1Server.close(() => r()));
    }
  });
  it('4) D1-08: after Fin, a trailing non-EOF frame on a stream the peer keeps open still aborts the subscription; a clean EOF does not need to', async () => {
    const run = async (tail: 'frame-then-hang' | 'eof'): Promise<AbortSignal> => {
      const { header, chunks, fin, client } = prerecordFixture();
      let seen: AbortSignal | undefined;
      const source: OutputStreamSource = {
        id: BUILDER,
        ingress: {
          async *subscribeOutput(req: { signal?: AbortSignal }) {
            seen = req.signal;
            yield create(SubscribeOutputResponseSchema, { dispatchResult: header });
            for (const c of chunks) yield c;
            yield fin;
            if (tail === 'eof') return;
            // The Builder replays its record status header and then leaves the stream open.
            yield create(SubscribeOutputResponseSchema, { dispatchResult: header });
            await new Promise<void>((resolve) => req.signal?.addEventListener('abort', () => resolve(), { once: true }));
          },
          async ackOutput() {
            return { acked: true } as never;
          },
        } as unknown as OutputStreamSource['ingress'],
      };
      const events: OutputStreamEvent[] = [];
      for await (const ev of client.streamOutput({
        sessionId: SESSION,
        taskId: TASK,
        sources: [source],
        beforeRecord: {
          taskHash: TASK_HASH,
          builders: [{ address: BUILDER }],
          earliestSubmitHeight: ORDER.earliestSubmitHeight,
          orderSequence: ORDER.orderSequence,
          modelId: DRAW_MODEL_ID,
          profileVersion: DRAW_PROFILE_VERSION,
          allowUnrecordedFin: true,
        },
      })) {
        events.push(ev);
      }
      expect(events.at(-1)).toMatchObject({ kind: 'fin', attested: true });
      // Past the 25 ms fallback, so a pass cannot be the timer's doing for the EOF case.
      await new Promise((r) => setTimeout(r, 80));
      return seen!;
    };
    expect((await run('frame-then-hang')).aborted).toBe(true);
    expect((await run('eof')).aborted).toBe(false);
  });

  it('5) D1-09: an HTTP/1.1 fallback of an HTTP/2-preferring endpoint expires and is probed again; a failed HTTP/2 prewarm is not permanent', async () => {
    const seen: string[] = [];
    let failHealthzOnH2 = false;
    let tlsConnections = 0;
    const adapter = connectNodeAdapter({
      routes(router) {
        router.service(IngressAPI, {
          async getTaskStatus(req: { taskId: string }) {
            return { taskId: req.taskId, state: 'PENDING' } as never;
          },
        } as never);
      },
    });
    const sessions = new Set<ServerHttp2Session>();
    const server = createHttp2SecureServer({ key: KEY, cert: CERT, allowHTTP1: true }, (req, res) => {
      if (req.url === '/healthz') {
        if (failHealthzOnH2 && req.httpVersion === '2.0') return; // never answers: the prewarm times out
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end('{"status":"ok"}');
        return;
      }
      seen.push(req.httpVersion);
      adapter(req, res);
    });
    server.on('session', (s) => {
      sessions.add(s);
      s.on('close', () => sessions.delete(s));
    });
    server.on('secureConnection', () => {
      tlsConnections++;
    });
    const destroySockets = trackTlsSockets(server);
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
    const uri = `https://127.0.0.1:${(server.address() as AddressInfo).port}`;
    const policy = { shareConnections: true, preferHttp2: true, http2ReprobeMs: 300, allowPrivateAddresses: true } as const;
    const call = async (i: number): Promise<void> => {
      const res = await new IngressClient(nexusIngressTransport(uri, EXPECTED_HASH, policy)).getTaskStatus(SESSION, deriveTaskId(SESSION, BigInt(i)));
      expect(res.state).toBe('PENDING');
    };
    try {
      // One timed-out HTTP/2 prewarm puts the endpoint on HTTP/1.1 ...
      failHealthzOnH2 = true;
      await prewarmNexusConnections(uri, EXPECTED_HASH, { ...policy, connections: 1, timeoutMs: 150 });
      failHealthzOnH2 = false;
      await call(1);
      expect(seen).toEqual(['1.1']);
      // ... but only until the fallback expires: the next call probes ALPN again and is back on HTTP/2.
      await new Promise((r) => setTimeout(r, 350));
      const before = tlsConnections;
      await call(2);
      expect(seen).toEqual(['1.1', '2.0']);
      expect(tlsConnections).toBeGreaterThan(before);
      await call(3);
      expect(seen).toEqual(['1.1', '2.0', '2.0']);
    } finally {
      for (const s of sessions) s.destroy();
      (server as unknown as { closeAllConnections?: () => void }).closeAllConnections?.();
      destroySockets();
      await new Promise<void>((r) => server.close(() => r()));
    }
  });

  it('6) D1-09: more concurrent streams than the HTTP/2 peer allows on the one shared session all complete, never exceeding the peer limit', async () => {
    const LIMIT = 2;
    const CALLS = 8;
    let active = 0;
    let peak = 0;
    let tlsConnections = 0;
    const versions = new Set<string>();
    const adapter = connectNodeAdapter({
      routes(router) {
        router.service(IngressAPI, {
          async getTaskStatus(req: { taskId: string }) {
            active++;
            peak = Math.max(peak, active);
            await new Promise((r) => setTimeout(r, 40));
            active--;
            return { taskId: req.taskId, state: 'PENDING' } as never;
          },
        } as never);
      },
    });
    const sessions = new Set<ServerHttp2Session>();
    const server = createHttp2SecureServer({ key: KEY, cert: CERT, allowHTTP1: true, settings: { maxConcurrentStreams: LIMIT } }, (req, res) => {
      if (req.url === '/healthz') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end('{"status":"ok"}');
        return;
      }
      versions.add(req.httpVersion);
      adapter(req, res);
    });
    server.on('session', (s) => {
      sessions.add(s);
      s.on('close', () => sessions.delete(s));
    });
    server.on('secureConnection', () => {
      tlsConnections++;
    });
    const destroySockets = trackTlsSockets(server);
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
    const uri = `https://127.0.0.1:${(server.address() as AddressInfo).port}`;
    try {
      expect(await prewarmNexusConnections(uri, EXPECTED_HASH, { ...H2_POLICY, connections: 1 })).toBe(1);
      const connsAfterPrewarm = tlsConnections;
      const results = await Promise.all(
        Array.from({ length: CALLS }, (_, i) =>
          new IngressClient(nexusIngressTransport(uri, EXPECTED_HASH, H2_POLICY)).getTaskStatus(SESSION, deriveTaskId(SESSION, BigInt(i))),
        ),
      );
      expect(results.map((r) => r.state)).toEqual(Array.from({ length: CALLS }, () => 'PENDING'));
      expect([...versions]).toEqual(['2.0']);
      expect(peak).toBeLessThanOrEqual(LIMIT);
      // Still the one session: streams past the limit waited, they did not open more connections.
      expect(tlsConnections).toBe(connsAfterPrewarm);
    } finally {
      for (const s of sessions) s.destroy();
      (server as unknown as { closeAllConnections?: () => void }).closeAllConnections?.();
      destroySockets();
      await new Promise<void>((r) => server.close(() => r()));
    }
  });
  it('7) N2: a prewarm while the shared HTTP/2 session is at the peer stream limit neither probes it nor disturbs the streams in flight; the endpoint stays on HTTP/2', async () => {
    const LIMIT = 2;
    let active = 0;
    let healthzOnH2 = 0;
    let tlsConnections = 0;
    const versions: string[] = [];
    let openGate!: () => void;
    const gate = new Promise<void>((r) => (openGate = r));
    const adapter = connectNodeAdapter({
      routes(router) {
        router.service(IngressAPI, {
          async getTaskStatus(req: { taskId: string }) {
            active++;
            await gate; // a long-lived stream: stays open until the test lets it finish
            active--;
            return { taskId: req.taskId, state: 'PENDING' } as never;
          },
        } as never);
      },
    });
    const sessions = new Set<ServerHttp2Session>();
    const server = createHttp2SecureServer({ key: KEY, cert: CERT, allowHTTP1: true, settings: { maxConcurrentStreams: LIMIT } }, (req, res) => {
      if (req.url === '/healthz') {
        if (req.httpVersion === '2.0') healthzOnH2++;
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end('{"status":"ok"}');
        return;
      }
      versions.push(req.httpVersion);
      adapter(req, res);
    });
    server.on('session', (s) => {
      sessions.add(s);
      s.on('close', () => sessions.delete(s));
    });
    server.on('secureConnection', () => {
      tlsConnections++;
    });
    const destroySockets = trackTlsSockets(server);
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
    const uri = `https://127.0.0.1:${(server.address() as AddressInfo).port}`;
    const policy = { shareConnections: true, preferHttp2: true, http2ReprobeMs: 60_000, allowPrivateAddresses: true } as const;
    const call = (i: number) => new IngressClient(nexusIngressTransport(uri, EXPECTED_HASH, policy)).getTaskStatus(SESSION, deriveTaskId(SESSION, BigInt(i)));
    try {
      expect(await prewarmNexusConnections(uri, EXPECTED_HASH, { ...policy, connections: 1 })).toBe(1);
      expect(healthzOnH2).toBe(1);
      const connsAfterPrewarm = tlsConnections;
      // fill the session: LIMIT streams in flight, held open by the server
      const inFlight = Array.from({ length: LIMIT }, (_, i) => call(i));
      const until = Date.now() + 5000;
      while (active < LIMIT && Date.now() < until) await new Promise((r) => setTimeout(r, 10));
      expect(active).toBe(LIMIT);

      // the periodic prewarm fires now, with a short timeout: a probe on this session would queue behind the two streams
      const t0 = Date.now();
      expect(await prewarmNexusConnections(uri, EXPECTED_HASH, { ...policy, connections: 1, timeoutMs: 150 })).toBe(1);
      expect(Date.now() - t0).toBeLessThan(100); // it did not wait for a probe
      expect(healthzOnH2).toBe(1); // and sent none on the loaded session
      await new Promise((r) => setTimeout(r, 250)); // past the probe timeout
      expect(active).toBe(LIMIT); // both streams still open

      openGate();
      expect((await Promise.all(inFlight)).map((r) => r.state)).toEqual(['PENDING', 'PENDING']);
      // still HTTP/2 on the same connection afterwards (no fallback to HTTP/1.1, no reconnect)
      expect((await call(9)).state).toBe('PENDING');
      expect(versions).toEqual(['2.0', '2.0', '2.0']);
      expect(tlsConnections).toBe(connsAfterPrewarm);
    } finally {
      openGate();
      for (const s of sessions) s.destroy();
      (server as unknown as { closeAllConnections?: () => void }).closeAllConnections?.();
      destroySockets();
      await new Promise<void>((r) => server.close(() => r()));
    }
  });

  it('8) N2: falling back to HTTP/1.1 after a failed first HTTP/2 warm-up does not abort the HTTP/2 session (a stream already on it completes)', async () => {
    let failHealthzOnH2 = true;
    let openGate!: () => void;
    const gate = new Promise<void>((r) => (openGate = r));
    const versions: string[] = [];
    let started = 0;
    const adapter = connectNodeAdapter({
      routes(router) {
        router.service(IngressAPI, {
          async getTaskStatus(req: { taskId: string }) {
            started++;
            if (req.taskId === deriveTaskId(SESSION, 1n)) await gate;
            return { taskId: req.taskId, state: 'PENDING' } as never;
          },
        } as never);
      },
    });
    const sessions = new Set<ServerHttp2Session>();
    const server = createHttp2SecureServer({ key: KEY, cert: CERT, allowHTTP1: true }, (req, res) => {
      if (req.url === '/healthz') {
        if (failHealthzOnH2 && req.httpVersion === '2.0') return; // never answered
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end('{"status":"ok"}');
        return;
      }
      versions.push(req.httpVersion);
      adapter(req, res);
    });
    server.on('session', (s) => {
      sessions.add(s);
      s.on('close', () => sessions.delete(s));
    });
    const destroySockets = trackTlsSockets(server);
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
    const uri = `https://127.0.0.1:${(server.address() as AddressInfo).port}`;
    const policy = { shareConnections: true, preferHttp2: true, http2ReprobeMs: 60_000, allowPrivateAddresses: true } as const;
    const call = (i: number) => new IngressClient(nexusIngressTransport(uri, EXPECTED_HASH, policy)).getTaskStatus(SESSION, deriveTaskId(SESSION, BigInt(i)));
    try {
      // the first warm-up opens the session and its probe hangs; while it hangs, a stream starts on that same session
      const warm = prewarmNexusConnections(uri, EXPECTED_HASH, { ...policy, connections: 1, timeoutMs: 400 });
      await new Promise((r) => setTimeout(r, 150));
      const held = call(1);
      const until = Date.now() + 2000;
      while (started < 1 && Date.now() < until) await new Promise((r) => setTimeout(r, 10));
      expect(versions).toEqual(['2.0']);
      await warm; // probe timed out -> endpoint falls back to HTTP/1.1 for new calls
      failHealthzOnH2 = false;
      expect((await call(2)).state).toBe('PENDING');
      expect(versions).toEqual(['2.0', '1.1']);
      // the stream that was on the HTTP/2 session is still alive and completes
      openGate();
      expect((await held).state).toBe('PENDING');
    } finally {
      openGate();
      for (const s of sessions) s.destroy();
      (server as unknown as { closeAllConnections?: () => void }).closeAllConnections?.();
      destroySockets();
      await new Promise<void>((r) => server.close(() => r()));
    }
  });
});
