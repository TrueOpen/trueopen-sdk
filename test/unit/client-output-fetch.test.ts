import { describe, it, expect } from 'vitest';
import { createRouterTransport, ConnectError, Code } from '@connectrpc/connect';
import type { Transport } from '@connectrpc/connect';
import { secp256k1 } from '@noble/curves/secp256k1';
import { IngressAPI } from '../../src/gen/nexus/v1/ingress_pb.js';
import type {
  FetchTaskDataRequest,
  GetTaskDataMetadataRequest,
  SubscribeOutputRequest,
} from '../../src/gen/nexus/v1/ingress_pb.js';
import { TrueOpenClient } from '../../src/client';
import { TrueOpenError } from '../../src/errors/errors';
import type { OutputTaskReader } from '../../src/client';
import type { ChainClient } from '../../src/transport/chain-client';
import type { ChainTaskSnapshot, InferReceiptView, StreamStateView } from '../../src/types/node';
import { sessionKeyFromPrivateKey } from '../../src/session/registered-session-key';
import type { ServiceKeyBinding } from '../../src/types/hub';
import { secp256k1PublicKey } from '../../src/signer/secp256k1';
import { ethSecp256k1Address } from '../../src/signer/eth-secp256k1';
import { privateKeyTypedDataSigner } from '../../src/signer/typed-data-signer';
import { mmrPrefixRoot } from '../../src/codec/mmr';
import {
  OUTPUT_MMR_DOMAIN,
  outputHash as outputMmrRoot,
  outputChunkSigningDigest,
  outputFinSigningDigest,
} from '../../src/output/output-commitment';
import { fromHex } from '../../src/util/bytes';
import { createMarkerStreamState } from '../../src/toolcall/stream-state';
import { createToolCallRegistry } from '../../src/toolcall/registry';
import type { ToolCallParser } from '../../src/toolcall/types';
import { hermesParser } from '../../src/toolcall/parsers/hermes';
import { hash32Text } from '../../src/codec/hash32';
import { sha256 } from '../../src/codec/hash';

const CHAIN_ID = 'trueopen-localnet-1';
const SESSION = '0xb793a05ff8441795fca46a890b906b0c81af9d8d7a4d53e82de53a1c917b9883';
const TASK = `0x${'d'.repeat(64)}`;
const TASK_HASH = `0x${'c'.repeat(64)}`;
const WINNER = 'trueopen1wltmkp6cpvulh9ya7z0hhw0cpgwsvsdccd5man';
const BUILDER = 'trueopen1870sqtdru7dj3xgwpzcexry0dwvyz2ku7xv9mg';

const PRIV = fromHex('0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20');
const WORKER_PRIV = fromHex('0302030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20');
const WORKER_PUB = secp256k1PublicKey(WORKER_PRIV);

const enc = new TextEncoder();
const CHUNKS = ['hello ', 'final ', 'output'].map((t) => enc.encode(t));
const BYTES = enc.encode('hello final output');
const ROOT = hash32Text(outputMmrRoot(CHUNKS));
// Phase 1: the chain's accepted dispatch ticket; chunks and Fins are signed over it.
const TICKET_HEX = `0x${'33'.repeat(32)}`;
const TICKET = fromHex(TICKET_HEX.slice(2));

function receiptFor(root: string, size: bigint, leaves: bigint): InferReceiptView {
  return { taskId: TASK, winnerWorker: WINNER, inferReceiptHash: `0x${'e'.repeat(64)}`, outputHash: root, outputSizeBytes: size, outputLeafCount: leaves, generatedTokenCount: 0n };
}

function taskReader(over: { task?: Partial<ChainTaskSnapshot>; receipt?: InferReceiptView | null } = {}): OutputTaskReader & { receiptReads: number } {
  const r = {
    receiptReads: 0,
    async queryTask(taskId: string): Promise<ChainTaskSnapshot> {
      return {
        view: 'active', taskId, dispatchTicketHash: TICKET_HEX, acceptedTaskHash: TASK_HASH, acceptedInputHash: `0x${'a'.repeat(64)}`, winnerWorker: WINNER,
        receiptStatus: 'RECEIPT_ACCEPTED', assignmentStatus: 'ASSIGNED', modelId: `0x${'b'.repeat(64)}`, profileVersion: 1n, orderSequence: 0n,
        ...over.task,
      };
    },
    async queryInferReceipt(): Promise<InferReceiptView | undefined> {
      r.receiptReads += 1;
      if (over.receipt === null) return undefined;
      return over.receipt ?? receiptFor(ROOT, BigInt(BYTES.length), 3n);
    },
  };
  return r;
}

function hub(status = 'ACTIVE') {
  const calls = { keys: [] as string[] };
  return {
    calls,
    getLatestHeight: async (): Promise<bigint> => 500n,
    getCurrentServiceKey: async (pt: string, addr: string): Promise<ServiceKeyBinding> => {
      calls.keys.push(`${pt}/${addr}`);
      return { participantType: pt, operatorAddress: addr, serviceAddress: addr, servicePubKey: WORKER_PUB, status, serviceAuthorizationNonce: 0n };
    },
  };
}

const fakeChain: ChainClient = {
  querySession: async () => { throw new Error('unused'); },
  querySessionNonce: async () => ({ nextSessionNonce: 0n }),
  createSession: async () => { throw new Error('unused'); },
  cancelOrder: async () => { throw new Error('unused'); },
  updateSessionKey: async () => { throw new Error('unused'); },
};

interface ServeLog {
  ranges: { offset: bigint; length: bigint }[];
  expiries: bigint[];
  fetchCalls: number;
}

/** A nexus that serves `object` from its task-data store, honouring signed ranges like nexus does. */
function dataTransport(
  object: Uint8Array,
  chunkLengths: number[],
  log: ServeLog,
  opts: { failOnce?: bigint; lieServed?: boolean; badOffset?: boolean; leafCount?: bigint; fin?: Record<string, unknown>; grantExpired?: boolean; mediaType?: string; deadFrom?: bigint } = {},
): Transport {
  let failed = false;
  return createRouterTransport(({ service }) => {
    service(IngressAPI, {
      getTaskDataMetadata(req: GetTaskDataMetadataRequest) {
        log.expiries.push(req.requestAuth?.expiryHeight ?? 0n);
        return {
          metadata: {
            objectRef: req.objectRef, sizeBytes: BigInt(object.length), mediaType: opts.mediaType ?? 'text/plain; charset=utf-8',
            chunkLengths, outputLeafCount: opts.leafCount ?? BigInt(chunkLengths.length),
            ...(opts.fin !== undefined ? { fin: opts.fin } : {}),
          },
          retainUntilHeight: 1000n,
        };
      },
      async *fetchTaskData(req: FetchTaskDataRequest) {
        log.fetchCalls += 1;
        log.expiries.push(req.requestAuth?.expiryHeight ?? 0n);
        const size = BigInt(object.length);
        const range = req.range ?? { offset: 0n, length: size };
        if (range.offset >= size) throw new ConnectError('range invalid', Code.InvalidArgument);
        log.ranges.push({ offset: range.offset, length: range.length });
        if (opts.grantExpired === true) throw new ConnectError('DATA_ACCESS_SESSION_GRANT_EXPIRED: key expired', Code.PermissionDenied);
        if (opts.deadFrom !== undefined && range.offset >= opts.deadFrom) throw new ConnectError('builder went away', Code.Unavailable);
        if (opts.failOnce !== undefined && range.offset === opts.failOnce && !failed) {
          failed = true;
          throw new ConnectError('connection reset', Code.Unavailable);
        }
        const served = opts.lieServed ? { offset: range.offset + 1n, length: range.length } : range;
        yield { frame: { case: 'header' as const, value: { objectRef: req.objectRef, totalSizeBytes: size, mediaType: 'text/plain', servedRange: served } } };
        const start = Number(range.offset);
        const end = start + Number(range.length);
        for (let off = start; off < end; off += 4) {
          const data = object.subarray(off, Math.min(off + 4, end));
          yield {
            frame: {
              case: 'chunk' as const,
              value: { offset: BigInt(off) + (opts.badOffset ? 1n : 0n), data, eof: off + 4 >= end },
            },
          };
        }
      },
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
    } as any);
  });
}

function makeClient(transport: Transport, reader: OutputTaskReader | null = taskReader(), h: unknown = hub()): TrueOpenClient {
  return new TrueOpenClient({
    chainId: CHAIN_ID, userAddress: ethSecp256k1Address(secp256k1PublicKey(PRIV), 'trueopen'),
    wallet: privateKeyTypedDataSigner(PRIV),
    chain: fakeChain, ingressTransport: transport, signatureChainId: 424242n,
    nonce: () => new Uint8Array(32).fill(7),
    ...(reader !== null ? { taskReader: reader } : {}),
    hub: h as never,
  });
}

const newLog = (): ServeLog => ({ ranges: [], expiries: [], fetchCalls: 0 });

describe('resolveOutputTrustAnchors', () => {
  it('derives task_hash, the winner service key and the accepted receipt from chain', async () => {
    const h = hub();
    const a = await makeClient(dataTransport(BYTES, [6, 6, 6], newLog()), taskReader(), h).resolveOutputTrustAnchors(TASK);
    expect(a.taskHash).toBe(TASK_HASH);
    expect(a.winnerWorker).toBe(WINNER);
    expect(a.workerServicePubKey).toEqual(WORKER_PUB);
    expect(a.outputHash).toBe(ROOT);
    expect(a.receipt?.outputSizeBytes).toBe(18n);
    expect(h.calls.keys).toEqual([`PARTICIPANT_TYPE_CORTEX/${WINNER}`]);
  });

  it('is retriable-pending before the winner or the receipt exists', async () => {
    const t = dataTransport(BYTES, [6, 6, 6], newLog());
    await expect(makeClient(t, taskReader({ task: { winnerWorker: '' } })).resolveOutputTrustAnchors(TASK))
      .rejects.toMatchObject({ code: 'OUTPUT_TRUST_ANCHOR_PENDING', retriable: true });
    await expect(makeClient(t, taskReader({ receipt: null })).resolveOutputTrustAnchors(TASK))
      .rejects.toMatchObject({ code: 'OUTPUT_TRUST_ANCHOR_PENDING', retriable: true });
    // Streaming does not need the receipt, so it is not read at all.
    const reader = taskReader({ receipt: null });
    const a = await makeClient(t, reader).resolveOutputTrustAnchors(TASK, { withReceipt: false });
    expect(a.outputHash).toBeUndefined();
    expect(reader.receiptReads).toBe(0);
  });

  it('is retriable-pending while the task is not on chain yet (node answers 404)', async () => {
    const reader: OutputTaskReader = {
      queryTask: async () => { throw new TrueOpenError('CHAIN_REJECT', 'CHAIN_QUERY_NOT_FOUND', 'chain query -> HTTP 404'); },
      queryInferReceipt: async () => undefined,
    };
    const e = await makeClient(dataTransport(BYTES, [6, 6, 6], newLog()), reader).resolveOutputTrustAnchors(TASK).catch((x: unknown) => x);
    expect(e).toMatchObject({ code: 'OUTPUT_TRUST_ANCHOR_PENDING', retriable: true });
    expect((e as Error).cause).toMatchObject({ code: 'CHAIN_QUERY_NOT_FOUND' });
    // Any other read failure is passed through unchanged.
    const broken: OutputTaskReader = {
      queryTask: async () => { throw new TrueOpenError('CHAIN_REJECT', 'CHAIN_QUERY_MALFORMED', 'bad body'); },
      queryInferReceipt: async () => undefined,
    };
    await expect(makeClient(dataTransport(BYTES, [6, 6, 6], newLog()), broken).resolveOutputTrustAnchors(TASK))
      .rejects.toMatchObject({ code: 'CHAIN_QUERY_MALFORMED' });
  });

  it('refuses a revoked Worker key and a receipt from another Worker', async () => {
    const t = dataTransport(BYTES, [6, 6, 6], newLog());
    await expect(makeClient(t, taskReader(), hub('REVOKED')).resolveOutputTrustAnchors(TASK))
      .rejects.toMatchObject({ code: 'OUTPUT_TRUST_ANCHOR_WORKER_KEY_INACTIVE' });
    const other = { ...receiptFor(ROOT, 18n, 3n), winnerWorker: BUILDER };
    await expect(makeClient(t, taskReader({ receipt: other })).resolveOutputTrustAnchors(TASK))
      .rejects.toMatchObject({ code: 'OUTPUT_TRUST_ANCHOR_INCONSISTENT' });
  });

  it('explains what is missing when not configured', async () => {
    await expect(makeClient(dataTransport(BYTES, [6, 6, 6], newLog()), null).resolveOutputTrustAnchors(TASK))
      .rejects.toMatchObject({ code: 'SDK_LOCAL_TRUST_ANCHORS_UNCONFIGURED' });
  });
});

describe('fetchTaskOutput', () => {
  it('uses chain anchors by default and fetches in ranges no larger than maxRangeBytes', async () => {
    const log = newLog();
    const got = await makeClient(dataTransport(BYTES, [6, 6, 6], log)).fetchTaskOutput({
      sessionId: SESSION, taskId: TASK, builderAddress: BUILDER, maxRangeBytes: 7,
    });
    expect(got.text).toBe('hello final output');
    expect(got.outputHash).toBe(ROOT);
    expect(got.taskHash).toBe(TASK_HASH);
    expect(got.chunks.map((c) => new TextDecoder().decode(c))).toEqual(['hello ', 'final ', 'output']);
    expect(log.ranges).toEqual([
      { offset: 0n, length: 7n },
      { offset: 7n, length: 7n },
      { offset: 14n, length: 4n },
    ]);
    // Expiry is latest height + 10, never the 20-block edge of nexus's window.
    expect(new Set(log.expiries)).toEqual(new Set([510n]));
  });

  it('returns the committed text as is: the SDK strips no EOS marker', async () => {
    const bytes = new TextEncoder().encode('9<|im_end|>');
    const root = hash32Text(outputMmrRoot([bytes]));
    const reader = taskReader({ receipt: receiptFor(root, BigInt(bytes.length), 1n) });
    const got = await makeClient(dataTransport(bytes, [bytes.length], newLog()), reader).fetchTaskOutput({
      sessionId: SESSION, taskId: TASK, builderAddress: BUILDER,
    });
    expect(got.text).toBe('9<|im_end|>');
  });

  it('defaults to nexus max range (8 MiB), so a small object is one range', async () => {
    const log = newLog();
    await makeClient(dataTransport(BYTES, [6, 6, 6], log)).fetchTaskOutput({ sessionId: SESSION, taskId: TASK, builderAddress: BUILDER });
    expect(log.ranges).toEqual([{ offset: 0n, length: 18n }]);
  });

  it('does not fetch a size-0 object and returns it verified as one zero-length leaf', async () => {
    const emptyRoot = hash32Text(outputMmrRoot([new Uint8Array(0)]));
    const log = newLog();
    const got = await makeClient(
      dataTransport(new Uint8Array(0), [0], log),
      taskReader({ receipt: receiptFor(emptyRoot, 0n, 1n) }),
    ).fetchTaskOutput({ sessionId: SESSION, taskId: TASK, builderAddress: BUILDER });
    expect(got.bytes.length).toBe(0);
    expect(got.text).toBe('');
    expect(got.chunks).toHaveLength(1);
    expect(got.outputHash).toBe(emptyRoot);
    expect(log.fetchCalls).toBe(0);
  });

  it('retries a range that failed on transport without refetching earlier ranges', async () => {
    const log = newLog();
    const started = Date.now();
    const got = await makeClient(dataTransport(BYTES, [6, 6, 6], log, { failOnce: 7n })).fetchTaskOutput({
      sessionId: SESSION, taskId: TASK, builderAddress: BUILDER, maxRangeBytes: 7,
    });
    expect(got.text).toBe('hello final output');
    expect(log.ranges.map((r) => r.offset)).toEqual([0n, 7n, 7n, 14n]);
    // Unavailable and ResourceExhausted mean the peer is already past what it can serve, so the
    // retry waits instead of adding another request to the same overload.
    expect(Date.now() - started).toBeGreaterThanOrEqual(150);
  });

  it('does not retry a range whose registered-key request the Builder reported expired (no grant to renew)', async () => {
    const KEY_PRIV = new Uint8Array(32).fill(0x41);
    const keyAddress = sessionKeyFromPrivateKey(KEY_PRIV).address;
    const user = ethSecp256k1Address(secp256k1PublicKey(PRIV), 'trueopen');
    const chain: ChainClient = {
      ...fakeChain,
      querySession: async (id: string): Promise<StreamStateView> => ({
        sessionId: id, owner: user, nextExpectedSequence: 0n, lastActiveHeight: 0n, openPendingCount: 0n, status: 'ACTIVE',
        sessionKey: keyAddress, sessionKeyExpiryHeight: 10_000n, sessionKeySpendCap: '0', sessionKeySpent: '0', sessionKeySetHeight: 1n,
      }),
    };
    const log = newLog();
    const client = new TrueOpenClient({
      chainId: CHAIN_ID, userAddress: user, wallet: privateKeyTypedDataSigner(PRIV),
      chain, ingressTransport: dataTransport(BYTES, [6, 6, 6], log, { grantExpired: true }), signatureChainId: 424242n,
      nonce: () => new Uint8Array(32).fill(7), taskReader: taskReader(), hub: hub() as never,
    });
    await client.useSessionKey(SESSION, KEY_PRIV);
    await expect(
      client.fetchTaskOutput({ sessionId: SESSION, taskId: TASK, builderAddress: BUILDER, rangeAttempts: 3 }),
    ).rejects.toMatchObject({ code: 'DATA_ACCESS_SESSION_GRANT_EXPIRED', retriable: false });
    // One attempt: the same key would get the same answer.
    expect(log.fetchCalls).toBe(1);
  });

  it('refuses a served_range or chunk offset other than the one requested', async () => {
    await expect(
      makeClient(dataTransport(BYTES, [6, 6, 6], newLog(), { lieServed: true })).fetchTaskOutput({
        sessionId: SESSION, taskId: TASK, builderAddress: BUILDER, maxRangeBytes: 7,
      }),
    ).rejects.toMatchObject({ code: 'NEXUS_FETCH_TASK_DATA_RANGE_INVALID' });
    await expect(
      makeClient(dataTransport(BYTES, [6, 6, 6], newLog(), { badOffset: true })).fetchTaskOutput({
        sessionId: SESSION, taskId: TASK, builderAddress: BUILDER,
      }),
    ).rejects.toMatchObject({ code: 'NEXUS_FETCH_TASK_DATA_RANGE_INVALID' });
  });

  it('refuses metadata whose size disagrees with the accepted receipt, before fetching', async () => {
    const log = newLog();
    await expect(
      makeClient(dataTransport(BYTES, [6, 6, 6], log), taskReader({ receipt: receiptFor(ROOT, 12n, 3n) })).fetchTaskOutput({
        sessionId: SESSION, taskId: TASK, builderAddress: BUILDER,
      }),
    ).rejects.toMatchObject({ code: 'DATA_OUTPUT_SIZE_MISMATCH' });
    expect(log.fetchCalls).toBe(0);
  });

  describe('stored Fin (ADR-0027)', () => {
    /** A Fin for BYTES as the Worker signs it; `over` tampers with what is served after signing. */
    function storedFin(finishReason = 3, over: Record<string, unknown> = {}, signer = WORKER_PRIV, ticket = TICKET) {
      const fields = { chainId: CHAIN_ID, taskHash: fromHex(TASK_HASH.slice(2)), dispatchTicketHash: ticket, finalSeq: 2n, outputMmrRoot: fromHex(ROOT.slice(2)), finishReason };
      const workerSignature = secp256k1.sign(outputFinSigningDigest(fields), signer).toCompactRawBytes();
      return { finalSeq: 2n, outputMmrRoot: fromHex(ROOT.slice(2)), dispatchTicketHash: ticket, finishReason, workerSignature, ...over };
    }
    const fetchWith = (fin: Record<string, unknown> | undefined) =>
      makeClient(dataTransport(BYTES, [6, 6, 6], newLog(), fin !== undefined ? { fin } : {}))
        .fetchTaskOutput({ sessionId: SESSION, taskId: TASK, builderAddress: BUILDER });

    it('returns the finish reason of a signed Fin that matches the object', async () => {
      await expect(fetchWith(storedFin(3))).resolves.toMatchObject({ finishReason: 3, text: 'hello final output' });
    });

    it('verifies against an explicitly given service key without a chain read', async () => {
      const got = await makeClient(dataTransport(BYTES, [6, 6, 6], newLog(), { fin: storedFin(1) }), null).fetchTaskOutput({
        sessionId: SESSION, taskId: TASK, taskHash: TASK_HASH, outputHash: ROOT, builderAddress: BUILDER,
        expiresAtHeight: 42n, workerServicePubKey: WORKER_PUB,
      });
      expect(got.finishReason).toBe(1);
    });

    it('leaves the reason unavailable without a Fin or with an unsigned one', async () => {
      expect((await fetchWith(undefined)).finishReason).toBeUndefined();
      expect((await fetchWith(storedFin(1, { workerSignature: new Uint8Array() }))).finishReason).toBeUndefined();
    });

    it('refuses a signed Fin whose signature, root or final_seq does not match', async () => {
      await expect(fetchWith(storedFin(3, {}, PRIV))).rejects.toMatchObject({ code: 'DATA_OUTPUT_FIN_SIGNATURE_INVALID' });
      await expect(fetchWith(storedFin(3, { finishReason: 1 }))).rejects.toMatchObject({ code: 'DATA_OUTPUT_FIN_SIGNATURE_INVALID' });
      await expect(fetchWith(storedFin(3, { outputMmrRoot: new Uint8Array(32) }))).rejects.toMatchObject({ code: 'DATA_OUTPUT_FIN_ROOT_MISMATCH' });
      await expect(fetchWith(storedFin(3, { finalSeq: 1n }))).rejects.toMatchObject({ code: 'DATA_OUTPUT_FIN_SEQ_MISMATCH' });
    });

    it('refuses a validly signed Fin of another dispatch attempt than the chain recorded (Phase 1)', async () => {
      const other = new Uint8Array(32).fill(0x44);
      await expect(fetchWith(storedFin(3, {}, WORKER_PRIV, other))).rejects.toMatchObject({ code: 'DATA_OUTPUT_ATTEMPT_MISMATCH' });
      // Without the chain's ticket (explicit anchors), the Fin is checked over the ticket it carries.
      const got = await makeClient(dataTransport(BYTES, [6, 6, 6], newLog(), { fin: storedFin(3, {}, WORKER_PRIV, other) }), null).fetchTaskOutput({
        sessionId: SESSION, taskId: TASK, taskHash: TASK_HASH, outputHash: ROOT, builderAddress: BUILDER,
        expiresAtHeight: 42n, workerServicePubKey: WORKER_PUB,
      });
      expect(got.finishReason).toBe(3);
    });
  });

  it('explicit hashes override the chain and need no chain reads', async () => {
    const log = newLog();
    const got = await makeClient(dataTransport(BYTES, [6, 6, 6], log), null).fetchTaskOutput({
      sessionId: SESSION, taskId: TASK, taskHash: TASK_HASH, outputHash: ROOT, builderAddress: BUILDER, expiresAtHeight: 42n,
    });
    expect(got.text).toBe('hello final output');
    expect(got.receipt).toBeUndefined();
    expect(new Set(log.expiries)).toEqual(new Set([42n]));
  });
});

describe('streamOutput trust anchors', () => {
  it('verifies frames against the chain-derived task_hash and winner key when none are passed', async () => {
    const frames = CHUNKS.map((text, i) => {
      const mmrRoot = mmrPrefixRoot(OUTPUT_MMR_DOMAIN, CHUNKS, i + 1);
      const digest = outputChunkSigningDigest({ chainId: CHAIN_ID, dispatchTicketHash: TICKET, taskHash: fromHex(TASK_HASH.slice(2)), seq: BigInt(i), mmrRoot });
      return {
        dispatchTicketHash: TICKET, seq: BigInt(i), text, mmrRoot, workerSignature: secp256k1.sign(digest, WORKER_PRIV).toCompactRawBytes(),
        attachment: new Uint8Array(), attachmentSignature: new Uint8Array(),
      };
    });
    const last = frames[frames.length - 1]!;
    const finDigest = outputFinSigningDigest({ chainId: CHAIN_ID, dispatchTicketHash: TICKET, taskHash: fromHex(TASK_HASH.slice(2)), finalSeq: last.seq, outputMmrRoot: last.mmrRoot, finishReason: 1 });
    const transport = createRouterTransport(({ service }) => {
      service(IngressAPI, {
        async *subscribeOutput(_req: SubscribeOutputRequest) {
          for (const f of frames) yield { frame: { case: 'chunk' as const, value: f } };
          yield {
            frame: {
              case: 'fin' as const,
              value: { dispatchTicketHash: TICKET, finalSeq: last.seq, outputMmrRoot: last.mmrRoot, finishReason: 1, workerSignature: secp256k1.sign(finDigest, WORKER_PRIV).toCompactRawBytes() },
            },
          };
        },
        ackOutput() { return { acked: true, alreadyAcked: false, ackedAt: 1n }; },
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
      } as any);
    });
    const reader = taskReader();
    const text: string[] = [];
    let attested = false;
    for await (const e of makeClient(transport, reader).streamOutput({ sessionId: SESSION, taskId: TASK })) {
      if (e.kind === 'chunk') text.push(e.text);
      else if (e.kind === 'fin') attested = e.attested;
    }
    expect(text.join('')).toBe('hello final output');
    expect(attested).toBe(true);
    // The receipt is not needed for streaming.
    expect(reader.receiptReads).toBe(0);
  });
});

describe('fetchAssistantMessage', () => {
  const parseCall = (inner: string) => {
    const at = inner.indexOf('|');
    return at < 0 ? undefined : { name: inner.slice(0, at), arguments: inner.slice(at + 1) };
  };
  const newState = () => createMarkerStreamState({ startMarker: '<tc>', endMarker: '</tc>', parseCall });
  // Same marker grammar in both directions, so the fetched full text and the parser agree.
  const hermes: ToolCallParser = {
    name: 'hermes',
    version: 1,
    createStreamState: newState,
    parseComplete(text) {
      const state = newState();
      const events = [...state.push(text), ...state.finish()];
      return {
        role: 'assistant',
        content: events.flatMap((e) => (e.kind === 'content' ? [e.text] : [])).join(''),
        toolCalls: events.flatMap((e) => (e.kind === 'tool-call-provisional' ? [e.call] : [])),
      };
    },
  };
  const registry = createToolCallRegistry([{ parser: hermes, conformance: 'vector-verified' }]);
  const TEXT = '<tc>get_weather|{"city":"London"}</tc> done';
  const fetch = (toolCallParser: { name: string; version: number }) => {
    const bytes = enc.encode(TEXT);
    const receipt = receiptFor(hash32Text(outputMmrRoot([bytes])), BigInt(bytes.length), 1n);
    return makeClient(dataTransport(bytes, [bytes.length], newLog()), taskReader({ receipt })).fetchAssistantMessage({
      sessionId: SESSION,
      taskId: TASK,
      builderAddress: BUILDER,
      expiresAtHeight: 510n,
      toolCallParser,
      registry,
    });
  };

  it('returns the fetched text with no tool calls when the profile pins no parser', async () => {
    expect(await fetch({ name: '', version: 0 })).toMatchObject({ role: 'assistant', content: TEXT, toolCalls: [] });
  });

  it('parses the fetched text when the profile pins a vector-verified parser', async () => {
    expect(await fetch({ name: 'hermes', version: 1 })).toMatchObject({
      role: 'assistant',
      content: ' done',
      toolCalls: [{ name: 'get_weather', arguments: '{"city":"London"}' }],
    });
  });
});

describe('fetchAssistantMessage with a reasoning parser (Manifest S7.3 rule 9)', () => {
  const DRAFT = '<tool_call>\n{"name": "delete_file", "arguments": {"path": "/"}}\n</tool_call>';
  const CALL = '<tool_call>\n{"name": "get_weather", "arguments": {"city": "London"}}\n</tool_call>';
  const OUTPUT = `<think>\nI could run ${DRAFT} but no.\n</think>\n\n${CALL}`;
  const fetch = (toolCallParser: { name: string; version: number }, reasoningParser: { name: string; version: number }) => {
    const bytes = enc.encode(OUTPUT);
    const receipt = receiptFor(hash32Text(outputMmrRoot([bytes])), BigInt(bytes.length), 1n);
    return makeClient(dataTransport(bytes, [bytes.length], newLog()), taskReader({ receipt })).fetchAssistantMessage({
      sessionId: SESSION,
      taskId: TASK,
      builderAddress: BUILDER,
      expiresAtHeight: 510n,
      toolCallParser,
      reasoningParser,
      registry: createToolCallRegistry([{ parser: hermesParser, conformance: 'unverified' }]),
      allowUnverified: true,
    });
  };
  const NONE = { name: '', version: 0 };
  const HERMES = { name: 'hermes', version: 1 };
  const QWEN3 = { name: 'qwen3', version: 1 };

  it('both: reasoning split first, the call drafted inside it is not a call', async () => {
    const m = await fetch(HERMES, QWEN3);
    expect(m.toolCalls.map((c) => c.name)).toEqual(['get_weather']);
    expect(m.reasoningContent).toBe(`I could run ${DRAFT} but no.`);
    expect(m.content).toBe('');
  });

  it('tool parser only: no separation, so the drafted call is surfaced too', async () => {
    const m = await fetch(HERMES, NONE);
    expect(m.toolCalls.map((c) => c.name)).toEqual(['delete_file', 'get_weather']);
    expect('reasoningContent' in m).toBe(false);
  });

  it('reasoning parser only: the remainder is plain content, with no tool parsing', async () => {
    const m = await fetch(NONE, QWEN3);
    expect(m.toolCalls).toEqual([]);
    expect(m.reasoningContent).toBe(`I could run ${DRAFT} but no.`);
    expect(m.content).toBe(CALL);
  });

  it('neither: the whole output is content', async () => {
    const m = await fetch(NONE, NONE);
    expect(m).toMatchObject({ role: 'assistant', content: OUTPUT, toolCalls: [] });
    expect(m.reasoningContent).toBeUndefined();
  });
});

describe('fetchAssistantMessage confirmation and Builder choice (sdk_详细设计 §5.3, §5.5)', () => {
  const NO_PARSER = { toolCallParser: { name: '', version: 0 } };
  /** A Fin over BYTES (chunks 6/6/6) as the Worker signs it. */
  function storedFin(finishReason: number) {
    const fields = { chainId: CHAIN_ID, taskHash: fromHex(TASK_HASH.slice(2)), dispatchTicketHash: TICKET, finalSeq: 2n, outputMmrRoot: fromHex(ROOT.slice(2)), finishReason };
    return { finalSeq: 2n, outputMmrRoot: fromHex(ROOT.slice(2)), dispatchTicketHash: TICKET, finishReason, workerSignature: secp256k1.sign(outputFinSigningDigest(fields), WORKER_PRIV).toCompactRawBytes() };
  }
  const B1 = 'trueopen1builder0000000000000000000000000001';
  const B2 = 'trueopen1builder0000000000000000000000000002';

  /** A client whose task reader names two Builders, each served by its own transport. */
  function routedClient(transports: Record<string, Transport>, reader = taskReader()) {
    const asked: string[] = [];
    const h = {
      ...hub(),
      getServiceDescriptor: async (address: string) => ({
        endpoints: [{ endpointKind: 'SERVICE_ENDPOINT_KIND_NEXUS_GRPC', uri: `https://${address}`, tlsPubkeyHash: '' }],
      }),
    };
    const client = new TrueOpenClient({
      chainId: CHAIN_ID, userAddress: ethSecp256k1Address(secp256k1PublicKey(PRIV), 'trueopen'),
      wallet: privateKeyTypedDataSigner(PRIV), chain: fakeChain, ingressTransport: dataTransport(BYTES, [6, 6, 6], newLog()),
      signatureChainId: 424242n, nonce: () => new Uint8Array(32).fill(7),
      taskReader: { ...reader, queryTaskBuilders: async () => [B1, B2] },
      hub: h as never,
      ingressTransportFactory: (uri: string) => { const a = uri.slice('https://'.length); asked.push(a); return transports[a]!; },
    });
    return { client, asked };
  }

  it('confirms against the receipt and carries the stored Fin\'s finish reason', async () => {
    const m = await makeClient(dataTransport(BYTES, [6, 6, 6], newLog(), { fin: storedFin(3) })).fetchAssistantMessage({
      sessionId: SESSION, taskId: TASK, builderAddress: BUILDER, ...NO_PARSER,
    });
    expect(m.finishReason).toBe(3);
    expect(m.confirmation).toMatchObject({
      type: 'confirmed', taskId: TASK, taskHash: TASK_HASH, winnerWorker: WINNER, outputHash: ROOT,
      outputLeafCount: 3n, outputSizeBytes: 18n, finishReason: 3,
    });
  });

  it('refuses to confirm without the accepted receipt', async () => {
    const anchors = await makeClient(dataTransport(BYTES, [6, 6, 6], newLog())).resolveOutputTrustAnchors(TASK, { withReceipt: false });
    await expect(makeClient(dataTransport(BYTES, [6, 6, 6], newLog())).fetchAssistantMessage({
      sessionId: SESSION, taskId: TASK, builderAddress: BUILDER, anchors, ...NO_PARSER,
    })).rejects.toMatchObject({ code: 'SDK_LOCAL_RECEIPT_REQUIRED' });
  });

  it('chooses the Builder: skips one without the signed Fin for one that stored it', async () => {
    const { client, asked } = routedClient({
      [B1]: dataTransport(BYTES, [6, 6, 6], newLog()),
      [B2]: dataTransport(BYTES, [6, 6, 6], newLog(), { fin: storedFin(1) }),
    });
    const m = await client.fetchAssistantMessage({ sessionId: SESSION, taskId: TASK, ...NO_PARSER });
    expect(asked).toEqual([B1, B2]);
    expect(m.finishReason).toBe(1);
  });

  it('returns the output with the reason unavailable when no Builder stored the Fin', async () => {
    const { client } = routedClient({
      [B1]: dataTransport(BYTES, [6, 6, 6], newLog()),
      [B2]: dataTransport(BYTES, [6, 6, 6], newLog()),
    });
    const m = await client.fetchAssistantMessage({ sessionId: SESSION, taskId: TASK, ...NO_PARSER });
    expect(m.content).toBe('hello final output');
    expect(m.finishReason).toBeUndefined();
  });

  it('moves past a failing Builder, and reports every failure when all fail', async () => {
    const broken = dataTransport(BYTES, [6, 6, 6], newLog(), { lieServed: true });
    const ok = routedClient({ [B1]: broken, [B2]: dataTransport(BYTES, [6, 6, 6], newLog(), { fin: storedFin(1) }) });
    expect((await ok.client.fetchAssistantMessage({ sessionId: SESSION, taskId: TASK, ...NO_PARSER })).finishReason).toBe(1);
    const none = routedClient({ [B1]: broken, [B2]: broken });
    await expect(none.client.fetchAssistantMessage({ sessionId: SESSION, taskId: TASK, ...NO_PARSER }))
      .rejects.toMatchObject({ code: 'DATA_OUTPUT_ALL_BUILDERS_FAILED', retriable: true });
  });

  /** A transport whose every call waits `ms` (or forever) before reaching `inner`. */
  function delayed(inner: Transport, ms: number | 'never'): Transport {
    const wait = () => (ms === 'never' ? new Promise<never>(() => {}) : new Promise<void>((r) => setTimeout(r, ms)));
    return {
      unary: async (...args: Parameters<Transport['unary']>) => { await wait(); return inner.unary(...args); },
      stream: async (...args: Parameters<Transport['stream']>) => { await wait(); return inner.stream(...args); },
    } as Transport;
  }

  it('asks the Builders at once: a signed Fin wins without waiting for a Builder that hangs', async () => {
    const { client } = routedClient({
      [B1]: delayed(dataTransport(BYTES, [6, 6, 6], newLog()), 'never'),
      [B2]: dataTransport(BYTES, [6, 6, 6], newLog(), { fin: storedFin(1) }),
    });
    const m = await client.fetchAssistantMessage({ sessionId: SESSION, taskId: TASK, ...NO_PARSER });
    expect(m.finishReason).toBe(1);
  });

  it('waits for a slower Builder that stored the signed Fin over a faster one without it', async () => {
    const { client } = routedClient({
      [B1]: dataTransport(BYTES, [6, 6, 6], newLog()),
      [B2]: delayed(dataTransport(BYTES, [6, 6, 6], newLog(), { fin: storedFin(3) }), 30),
    });
    const m = await client.fetchAssistantMessage({ sessionId: SESSION, taskId: TASK, ...NO_PARSER });
    expect(m.finishReason).toBe(3);
  });

  it('says what it needs when it cannot choose the Builder', async () => {
    await expect(makeClient(dataTransport(BYTES, [6, 6, 6], newLog())).fetchAssistantMessage({ sessionId: SESSION, taskId: TASK, ...NO_PARSER }))
      .rejects.toMatchObject({ code: 'SDK_LOCAL_BUILDER_ROUTING_UNCONFIGURED' });
  });
});

describe('assistantTurn (sdk_详细设计 §5.2, §5.5)', () => {
  const OUT = ['<think>\nneed the weather\n</think>\n\n<tool', '_call>\n{"name": "get_weather", "arguments": {"city": "Paris"}}\n</tool_call>'];
  const CH = OUT.map((t) => enc.encode(t));
  const OUT_ROOT = hash32Text(outputMmrRoot(CH));
  const OUT_SIZE = BigInt(CH.reduce((n, c) => n + c.length, 0));

  function streamTransport(finishReason = 1) {
    const frames = CH.map((text, i) => {
      const mmrRoot = mmrPrefixRoot(OUTPUT_MMR_DOMAIN, CH, i + 1);
      const digest = outputChunkSigningDigest({ chainId: CHAIN_ID, taskHash: fromHex(TASK_HASH.slice(2)), dispatchTicketHash: TICKET, seq: BigInt(i), mmrRoot });
      return { dispatchTicketHash: TICKET, seq: BigInt(i), text, mmrRoot, workerSignature: secp256k1.sign(digest, WORKER_PRIV).toCompactRawBytes(), attachment: new Uint8Array(), attachmentSignature: new Uint8Array() };
    });
    const last = frames[frames.length - 1]!;
    const finDigest = outputFinSigningDigest({ chainId: CHAIN_ID, taskHash: fromHex(TASK_HASH.slice(2)), dispatchTicketHash: TICKET, finalSeq: last.seq, outputMmrRoot: last.mmrRoot, finishReason });
    return createRouterTransport(({ service }) => {
      service(IngressAPI, {
        async *subscribeOutput() {
          for (const f of frames) yield { frame: { case: 'chunk' as const, value: f } };
          yield { frame: { case: 'fin' as const, value: { dispatchTicketHash: TICKET, finalSeq: last.seq, outputMmrRoot: last.mmrRoot, finishReason, workerSignature: secp256k1.sign(finDigest, WORKER_PRIV).toCompactRawBytes() } } };
        },
        ackOutput() { return { acked: true, alreadyAcked: false, ackedAt: 1n }; },
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
      } as any);
    });
  }

  /** A task reader whose receipt appears only after `pendingReads` reads. */
  function readerWithReceipt(pendingReads: number) {
    const base = taskReader({ receipt: receiptFor(OUT_ROOT, OUT_SIZE, BigInt(CH.length)) });
    let reads = 0;
    return { ...base, queryInferReceipt: async (id: string) => (reads++ < pendingReads ? undefined : base.queryInferReceipt(id)) };
  }

  /** A hub whose profile pins hermes@1 and qwen3@1, as the devnet profile does. */
  const profileHub = () => ({
    ...hub(),
    getProfile: async () => ({ toolCallParser: { name: 'hermes', version: 1 }, reasoningParser: { name: 'qwen3', version: 1 } }),
  });

  async function run(client: TrueOpenClient, extra: Record<string, unknown> = {}) {
    const events: Array<{ kind: string; text?: string; message?: { toolCalls: unknown[]; finishReason?: number; reasoningContent?: string; content: string } }> = [];
    for await (const e of client.assistantTurn({ sessionId: SESSION, taskId: TASK, receiptPollIntervalMs: 1, ...extra })) events.push(e as never);
    return events;
  }

  it('streams reasoning and content, then yields the confirmed calls and finish reason', async () => {
    const events = await run(makeClient(streamTransport(1), readerWithReceipt(2), profileHub()));
    expect(events.filter((e) => e.kind === 'reasoning').map((e) => e.text).join('')).toBe('need the weather');
    expect(events.some((e) => e.kind === 'content' && e.text!.includes('tool_call'))).toBe(false);
    // No call from unconfirmed frames is handed out: only reasoning, content, then confirmed.
    expect(events.every((e) => ['reasoning', 'content', 'confirmed'].includes(e.kind))).toBe(true);
    const confirmed = events.at(-1)!;
    expect(confirmed.kind).toBe('confirmed');
    expect(confirmed.message).toMatchObject({
      reasoningContent: 'need the weather', content: '', finishReason: 1,
      toolCalls: [{ name: 'get_weather', arguments: '{"city": "Paris"}' }],
    });
  });

  it('keeps the closed calls of a truncated turn; the finish reason says it was cut off', async () => {
    const events = await run(makeClient(streamTransport(3), readerWithReceipt(0), profileHub()));
    expect(events.at(-1)!.message).toMatchObject({ finishReason: 3, toolCalls: [{ name: 'get_weather' }] });
  });

  it('uses no unverified parser unless allowed: the output is content with no calls', async () => {
    // The built-ins are vector-verified; a registry that holds an unverified parser exercises the rule.
    const registry = createToolCallRegistry([{ parser: hermesParser, conformance: 'unverified' }]);
    const events = await run(makeClient(streamTransport(1), readerWithReceipt(0), profileHub()), { registry });
    expect(events.at(-1)!.message).toMatchObject({ toolCalls: [] });
    expect(events.at(-1)!.message!.content).toContain('<tool_call>');
    const allowed = await run(makeClient(streamTransport(1), readerWithReceipt(0), profileHub()), { registry, allowUnverified: true });
    expect(allowed.at(-1)!.message).toMatchObject({ toolCalls: [{ name: 'get_weather' }] });
  });

  /** A reader whose task (and so its winner and ticket) is not on chain for the first `pendingReads` reads. */
  function readerNotYetOnChain(pendingReads: number) {
    const base = readerWithReceipt(0);
    let reads = 0;
    return {
      ...base,
      taskReads: () => reads,
      queryTask: async (id: string) => {
        if (reads++ < pendingReads) throw new TrueOpenError('CHAIN_REJECT', 'CHAIN_QUERY_NOT_FOUND', 'chain query -> HTTP 404');
        return base.queryTask(id);
      },
    };
  }

  it('starts before the task is on chain: waits for the anchors and the profile, then streams and confirms', async () => {
    const reader = readerNotYetOnChain(3);
    const events = await run(makeClient(streamTransport(1), reader, profileHub()), {
      allowUnverified: true, waitForAnchors: { sessionId: SESSION, pollIntervalMs: 1 },
    });
    expect(reader.taskReads()).toBeGreaterThan(3);
    expect(events.at(-1)!.message).toMatchObject({ toolCalls: [{ name: 'get_weather' }], finishReason: 1 });
  });

  it('waits for the chain by default, without any wait option', async () => {
    const reader = readerNotYetOnChain(1);
    const events = await run(makeClient(streamTransport(1), reader, profileHub()), { allowUnverified: true });
    expect(events.at(-1)!.kind).toBe('confirmed');
  });

  it('reads the parsers of `model` without reading the task first', async () => {
    const asked: Array<[string, bigint]> = [];
    const h = { ...profileHub(), getProfile: async (id: string, v: bigint) => { asked.push([id, v]); return profileHub().getProfile(); } };
    const MODEL = `0x${'d'.repeat(64)}`;
    const events = await run(makeClient(streamTransport(1), readerWithReceipt(0), h), {
      allowUnverified: true, model: { modelId: MODEL, profileVersion: 7 },
    });
    // The parsers come from `model`; the only other profile read is the task's runtime class for
    // the output trust anchors (the task itself is read for those anyway).
    expect(asked).toContainEqual([MODEL, 7n]);
    expect(asked.filter(([id]) => id === MODEL)).toEqual([[MODEL, 7n]]);
    expect(events.at(-1)!.message).toMatchObject({ toolCalls: [{ name: 'get_weather' }] });
  });

  it('refuses to stream an image/video task: its output is one delivered file', async () => {
    const h = { ...profileHub(), getProfile: async () => ({ ...(await profileHub().getProfile()), runtimeClass: 'DIFFUSION_STEP_SAMPLE_V1' }) };
    await expect(run(makeClient(streamTransport(1), readerWithReceipt(0), h), { allowUnverified: true }))
      .rejects.toMatchObject({ code: 'SDK_LOCAL_OUTPUT_IS_A_FILE' });
  });

  it('gives up waiting for a task that never reaches the chain', async () => {
    await expect(run(makeClient(streamTransport(1), readerNotYetOnChain(1_000_000), profileHub()), {
      allowUnverified: true, waitForAnchors: { sessionId: SESSION, pollIntervalMs: 1, timeoutMs: 30 },
    })).rejects.toMatchObject({ code: 'OUTPUT_TRUST_ANCHOR_TIMEOUT', retriable: true });
  });

  it('times out waiting for the receipt with a retriable error', async () => {
    await expect(run(makeClient(streamTransport(1), readerWithReceipt(1_000_000), profileHub()), { receiptTimeoutMs: 20 }))
      .rejects.toMatchObject({ code: 'OUTPUT_RECEIPT_TIMEOUT', retriable: true });
  });
});

describe('fetchGeneratedFile (wire#69 §4.4: a delivered file checked by SHA-256)', () => {
  // A stand-in PNG: the signature, then bytes. output_hash is the SHA-256 of the exact bytes.
  const FILE = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, ...Array.from({ length: 29 }, (_, i) => (i * 29 + 7) & 0xff)]);
  const FILE_HASH = hash32Text(sha256(FILE));
  const fileReceipt = (over: Partial<InferReceiptView> = {}) => ({ ...receiptFor(FILE_HASH, BigInt(FILE.length), 1n), ...over });
  const png = (log = newLog(), o: Parameters<typeof dataTransport>[3] = {}, file = FILE) => dataTransport(file, [], log, { leafCount: 1n, mediaType: 'image/png', ...o });
  const B1 = 'trueopen1builder0000000000000000000000000001';
  const B2 = 'trueopen1builder0000000000000000000000000002';
  const B3 = 'trueopen1builder0000000000000000000000000003';

  function routed(transports: Record<string, Transport>) {
    const asked: string[] = [];
    const h = { ...hub(), getServiceDescriptor: async (a: string) => ({ endpoints: [{ endpointKind: 'SERVICE_ENDPOINT_KIND_NEXUS_GRPC', uri: `https://${a}`, tlsPubkeyHash: '' }] }) };
    const client = new TrueOpenClient({
      chainId: CHAIN_ID, userAddress: ethSecp256k1Address(secp256k1PublicKey(PRIV), 'trueopen'),
      wallet: privateKeyTypedDataSigner(PRIV), chain: fakeChain, ingressTransport: png(),
      signatureChainId: 424242n, nonce: () => new Uint8Array(32).fill(7),
      taskReader: { ...taskReader({ receipt: fileReceipt() }), queryTaskBuilders: async () => Object.keys(transports) },
      hub: h as never,
      ingressTransportFactory: (uri: string) => { const a = uri.slice('https://'.length); asked.push(a); return transports[a]!; },
    });
    return { client, asked };
  }

  it('fetches the whole file in ranges and checks it against the accepted receipt', async () => {
    const log = newLog();
    const got = await makeClient(png(log), taskReader({ receipt: fileReceipt({ generatedTokenCount: 260n }) })).fetchGeneratedFile({
      sessionId: SESSION, taskId: TASK, builderAddress: BUILDER, maxRangeBytes: 16, taskType: 5,
    });
    expect(got.bytes).toEqual(FILE);
    // The receipt's count is the order's work units W.
    expect(got.workUnits).toBe(260n);
    expect(got.outputHash).toBe(FILE_HASH);
    expect(got.mediaType).toBe('image/png');
    expect(got.sizeBytes).toBe(37n);
    expect(got.receipt?.outputLeafCount).toBe(1n);
    expect(log.ranges.map((r) => [Number(r.offset), Number(r.length)])).toEqual([[0, 16], [16, 16], [32, 5]]);
  });

  it('refuses a file whose SHA-256 is not output_hash, and a receipt of another shape', async () => {
    const other = FILE.slice();
    other[30] = other[30]! ^ 1;
    const call = (t: Transport, r: InferReceiptView) => makeClient(t, taskReader({ receipt: r })).fetchGeneratedFile({ sessionId: SESSION, taskId: TASK, builderAddress: BUILDER });
    await expect(call(png(newLog(), {}, other), fileReceipt())).rejects.toMatchObject({ code: 'DATA_OUTPUT_HASH_MISMATCH' });
    await expect(call(png(), fileReceipt({ outputSizeBytes: 36n }))).rejects.toMatchObject({ code: 'DATA_OUTPUT_SIZE_MISMATCH' });
    await expect(call(png(), fileReceipt({ outputLeafCount: 3n }))).rejects.toMatchObject({ code: 'DATA_OUTPUT_SIZE_MISMATCH' });
  });

  it('without a receipt, the Builder\'s size is bounded by maxBytes (default 1 GiB) before anything is allocated (audit 2026-12-08 round 3 S4)', async () => {
    const call = (maxBytes?: number) =>
      makeClient(png(), taskReader()).fetchGeneratedFile({
        sessionId: SESSION, taskId: TASK, builderAddress: BUILDER, taskHash: `0x${'1'.repeat(64)}`, outputHash: FILE_HASH, ...(maxBytes !== undefined ? { maxBytes } : {}),
      });
    expect((await call()).bytes).toEqual(FILE);
    expect((await call(FILE.length)).bytes).toEqual(FILE);
    await expect(call(FILE.length - 1)).rejects.toMatchObject({ code: 'DATA_OUTPUT_SIZE_MISMATCH' });
  });

  it('refuses a media type that is not the task type\'s, or that the file does not match', async () => {
    const call = (t: Transport, taskType?: number) =>
      makeClient(t, taskReader({ receipt: fileReceipt() })).fetchGeneratedFile({ sessionId: SESSION, taskId: TASK, builderAddress: BUILDER, ...(taskType !== undefined ? { taskType } : {}) });
    await expect(call(png(), 7)).rejects.toMatchObject({ code: 'DATA_OUTPUT_MEDIA_TYPE_MISMATCH' });
    await expect(call(png(newLog(), { mediaType: 'text/plain' }))).rejects.toMatchObject({ code: 'DATA_OUTPUT_MEDIA_TYPE_MISMATCH' });
    // Labelled video/mp4, but the bytes are a PNG.
    await expect(call(png(newLog(), { mediaType: 'video/mp4' }))).rejects.toMatchObject({ code: 'DATA_OUTPUT_MEDIA_TYPE_MISMATCH' });
  });

  it('fetches a speech order\'s WAV as audio/wav and checks its signature (wire ANCHOR_SPEECH_GENERATION_V1 §5)', async () => {
    // A canonical mono 24 kHz WAV of three frames.
    const wav = new Uint8Array([
      0x52, 0x49, 0x46, 0x46, 42, 0, 0, 0, 0x57, 0x41, 0x56, 0x45, 0x66, 0x6d, 0x74, 0x20, 16, 0, 0, 0, 1, 0, 1, 0,
      0xc0, 0x5d, 0, 0, 0x80, 0xbb, 0, 0, 2, 0, 16, 0, 0x64, 0x61, 0x74, 0x61, 6, 0, 0, 0, 1, 2, 3, 4, 5, 6,
    ]);
    const hash = hash32Text(sha256(wav));
    const receipt = receiptFor(hash, BigInt(wav.length), 1n);
    const call = (mediaType: string, taskType?: number, file = wav) =>
      makeClient(dataTransport(file, [], newLog(), { leafCount: 1n, mediaType }), taskReader({ receipt: file === wav ? receipt : receiptFor(hash32Text(sha256(file)), BigInt(file.length), 1n) }))
        .fetchGeneratedFile({ sessionId: SESSION, taskId: TASK, builderAddress: BUILDER, ...(taskType !== undefined ? { taskType } : {}) });
    const got = await call('audio/wav', 8);
    expect(got.bytes).toEqual(wav);
    expect(got.mediaType).toBe('audio/wav');
    expect(got.outputHash).toBe(hash);
    expect((await call('audio/wav')).mediaType).toBe('audio/wav');
    // The task type's media type, and the file's own header, must agree.
    await expect(call('audio/wav', 5)).rejects.toMatchObject({ code: 'DATA_OUTPUT_MEDIA_TYPE_MISMATCH' });
    await expect(call('image/png', 8)).rejects.toMatchObject({ code: 'DATA_OUTPUT_MEDIA_TYPE_MISMATCH' });
    await expect(call('audio/wav', 8, FILE)).rejects.toMatchObject({ code: 'DATA_OUTPUT_MEDIA_TYPE_MISMATCH' });
    await expect(call('audio/wav', 9)).rejects.toMatchObject({ code: 'SDK_LOCAL_TASK_TYPE_INVALID' });
  });

  it('without a Builder, asks the Task Builders one at a time and resumes where the last one stopped', async () => {
    const l1 = newLog();
    const l2 = newLog();
    const { client, asked } = routed({ [B1]: png(l1, { deadFrom: 16n }), [B2]: png(l2), [B3]: png() });
    const got = await client.fetchGeneratedFile({ sessionId: SESSION, taskId: TASK, maxRangeBytes: 16, rangeAttempts: 1 });
    expect(got.bytes).toEqual(FILE);
    expect(got.builderAddress).toBe(B2);
    expect(asked).toEqual([B1, B2]);
    // B2 starts at the first byte B1 did not deliver.
    expect(l2.ranges.map((r) => Number(r.offset))).toEqual([16, 32]);
  });

  it('fetches again whole when a file assembled from several Builders does not match, and moves on from a bad one', async () => {
    const bad = FILE.slice();
    bad[3] = bad[3]! ^ 1; // inside the first range, which B1 serves before it stops
    const l2 = newLog();
    const { client } = routed({ [B1]: png(newLog(), { deadFrom: 16n }, bad), [B2]: png(l2) });
    const got = await client.fetchGeneratedFile({ sessionId: SESSION, taskId: TASK, maxRangeBytes: 16, rangeAttempts: 1 });
    expect(got.bytes).toEqual(FILE);
    expect(l2.ranges.map((r) => Number(r.offset))).toEqual([16, 32, 0, 16, 32]);
  });

  it('reports every Builder when none returns the file (retriable)', async () => {
    const { client } = routed({ [B1]: png(newLog(), { deadFrom: 0n }), [B2]: png(newLog(), { mediaType: 'text/plain' }) });
    const e = await client.fetchGeneratedFile({ sessionId: SESSION, taskId: TASK, rangeAttempts: 1 }).catch((x: unknown) => x);
    expect(e).toMatchObject({ code: 'DATA_OUTPUT_ALL_BUILDERS_FAILED', retriable: true });
    expect((e as { details: { failures: { address: string }[] } }).details.failures.map((f) => f.address)).toEqual([B1, B2]);
  });
});

describe('output kind from the profile runtime class (anchors.runtimeClass)', () => {
  const hubWithClass = (runtimeClass: string) => ({ ...hub(), getProfile: async () => ({ runtimeClass }) });
  const TEXT = 'CAUSAL_LM_PREFILL_LOGPROBS_V1';
  const DIFFUSION = 'DIFFUSION_STEP_SAMPLE_V1';

  it('reads the class once per profile and carries it on the anchors', async () => {
    let reads = 0;
    const h = { ...hub(), getProfile: async () => { reads += 1; return { runtimeClass: TEXT }; } };
    const client = makeClient(dataTransport(BYTES, [6, 6, 6], newLog()), taskReader(), h);
    expect((await client.resolveOutputTrustAnchors(TASK)).runtimeClass).toBe(TEXT);
    expect((await client.resolveOutputTrustAnchors(TASK, { withReceipt: false })).runtimeClass).toBe(TEXT);
    expect(reads).toBe(1);
    // Without getProfile the anchors say nothing about the kind, and nothing is refused.
    expect((await makeClient(dataTransport(BYTES, [6, 6, 6], newLog())).resolveOutputTrustAnchors(TASK)).runtimeClass).toBeUndefined();
  });

  it('fetchTaskOutput refuses an image/video task; fetchGeneratedFile refuses a text task', async () => {
    const p = { sessionId: SESSION, taskId: TASK, builderAddress: BUILDER };
    await expect(makeClient(dataTransport(BYTES, [6, 6, 6], newLog()), taskReader(), hubWithClass(DIFFUSION)).fetchTaskOutput(p))
      .rejects.toMatchObject({ code: 'SDK_LOCAL_OUTPUT_IS_A_FILE' });
    await expect(makeClient(dataTransport(BYTES, [6, 6, 6], newLog()), taskReader(), hubWithClass(TEXT)).fetchGeneratedFile(p))
      .rejects.toMatchObject({ code: 'SDK_LOCAL_OUTPUT_NOT_A_FILE' });
    // The text task still fetches as chunks.
    const got = await makeClient(dataTransport(BYTES, [6, 6, 6], newLog()), taskReader(), hubWithClass(TEXT)).fetchTaskOutput(p);
    expect(got.text).toBe('hello final output');
  });

  it('fetches whole-file outputs for runtime_class = "ivc4" (video/mp4) and "SPEECH_TRANSCRIBE_V1" (TaskType = 10, application/json)', async () => {
    // 1. ivc4 MP4 video (leading ftyp box at offset 4)
    const mp4 = new Uint8Array([0, 0, 0, 16, 0x66, 0x74, 0x79, 0x70, 0x69, 0x73, 0x6f, 0x6d, 0, 0, 2, 0]);
    const mp4Hash = hash32Text(sha256(mp4));
    const mp4Client = makeClient(
      dataTransport(mp4, [], newLog(), { leafCount: 1n, mediaType: 'video/mp4' }),
      taskReader({ receipt: receiptFor(mp4Hash, BigInt(mp4.length), 1n) }),
      hubWithClass('ivc4'),
    );
    await expect(mp4Client.fetchTaskOutput({ sessionId: SESSION, taskId: TASK, builderAddress: BUILDER }))
      .rejects.toMatchObject({ code: 'SDK_LOCAL_OUTPUT_IS_A_FILE' });
    const gotMp4 = await mp4Client.fetchGeneratedFile({
      sessionId: SESSION,
      taskId: TASK,
      builderAddress: BUILDER,
      taskType: 7,
    });
    expect(gotMp4.bytes).toEqual(mp4);
    expect(gotMp4.mediaType).toBe('video/mp4');
    expect(gotMp4.outputHash).toBe(mp4Hash);

    // 2. SPEECH_TRANSCRIBE_V1 transcript (TaskType = 10, application/json)
    const transcriptBytes = new TextEncoder().encode(
      JSON.stringify({
        text: 'Hello deterministic Whisper transcript.',
        language: 'en',
        task: 'transcribe',
        segments: [{ chunk_index: 0, start_ms: 0, end_ms: 2500, text: 'Hello deterministic Whisper transcript.' }],
      }),
    );
    const transcriptHash = hash32Text(sha256(transcriptBytes));
    const asrClient = makeClient(
      dataTransport(transcriptBytes, [], newLog(), { leafCount: 1n, mediaType: 'application/json' }),
      taskReader({ receipt: receiptFor(transcriptHash, BigInt(transcriptBytes.length), 1n) }),
      hubWithClass('SPEECH_TRANSCRIBE_V1'),
    );
    await expect(asrClient.fetchTaskOutput({ sessionId: SESSION, taskId: TASK, builderAddress: BUILDER }))
      .rejects.toMatchObject({ code: 'SDK_LOCAL_OUTPUT_IS_A_FILE' });
    const gotAsr = await asrClient.fetchGeneratedFile({
      sessionId: SESSION,
      taskId: TASK,
      builderAddress: BUILDER,
      taskType: 10,
    });
    expect(gotAsr.bytes).toEqual(transcriptBytes);
    expect(gotAsr.mediaType).toBe('application/json');
    expect(gotAsr.outputHash).toBe(transcriptHash);

    // Non-JSON bytes served under application/json are rejected as DATA_OUTPUT_MEDIA_TYPE_MISMATCH
    const badAsrClient = makeClient(
      dataTransport(mp4, [], newLog(), { leafCount: 1n, mediaType: 'application/json' }),
      taskReader({ receipt: receiptFor(mp4Hash, BigInt(mp4.length), 1n) }),
      hubWithClass('SPEECH_TRANSCRIBE_V1'),
    );
    await expect(
      badAsrClient.fetchGeneratedFile({ sessionId: SESSION, taskId: TASK, builderAddress: BUILDER, taskType: 10 }),
    ).rejects.toMatchObject({ code: 'DATA_OUTPUT_MEDIA_TYPE_MISMATCH' });
  });
});
