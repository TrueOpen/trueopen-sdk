const dispatchTicketHash = new Uint8Array(32).fill(3);
const ticketText = `0x${'03'.repeat(32)}`;
import { describe, it, expect } from 'vitest';
import { createRouterTransport } from '@connectrpc/connect';
import type { Transport } from '@connectrpc/connect';
import { IngressAPI } from '../../src/gen/nexus/v1/ingress_pb.js';
import type {
  PrepareChallengeRequest,
  GetTaskEventsRequest,
  SubscribeOutputRequest,
  AckOutputRequest,
} from '../../src/gen/nexus/v1/ingress_pb.js';
import { FinishReasonV1 } from '../../src/gen/task/v1/evidence_pb.js';
import { ethSecp256k1Address } from '../../src/signer/eth-secp256k1';
import { privateKeyTypedDataSigner } from '../../src/signer/typed-data-signer';
import { TrueOpenClient } from '../../src/client';
import { sha256 } from '../../src/codec/hash';
import type { ChainClient } from '../../src/transport/chain-client';
import { secp256k1 } from '@noble/curves/secp256k1';
import { secp256k1PublicKey } from '../../src/signer/secp256k1';
import { mmrPrefixRoot } from '../../src/codec/mmr';
import { OUTPUT_MMR_DOMAIN, OutputStreamVerifier, outputChunkSigningDigest, outputFinSigningDigest } from '../../src/output/output-commitment';
import { fromHex } from '../../src/util/bytes';
import { hash32Text } from '../../src/codec/hash32';
import { TrueOpenError } from '../../src/errors/errors';
import { createMarkerStreamState } from '../../src/toolcall/stream-state';
import { createToolCallRegistry } from '../../src/toolcall/registry';
import { createReasoningRegistry, qwen3ReasoningParser } from '../../src/toolcall/reasoning';
import type { AssistantStreamEvent, ParserRef, ToolCallParser } from '../../src/toolcall/types';

// deriveTaskId requires Hash32 text, 0x + 64 lowercase hex (raw Hash32 goes into the preimage).
const SESSION = '0xb793a05ff8441795fca46a890b906b0c81af9d8d7a4d53e82de53a1c917b9883';
/** Request bodies decode task_id strictly as 0x + 64 lowercase hex. */
const TASK = `0x${'e4'.repeat(32)}`;

const PRIV = fromHex('0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20');
const pub = secp256k1PublicKey(PRIV);

const wallet = privateKeyTypedDataSigner(PRIV);
const USER = ethSecp256k1Address(pub, 'trueopen');

const PAYLOAD = new TextEncoder().encode('trueopen-input');

function fakeChain(cap: { cancel?: unknown } = {}): ChainClient {
  return {
    async querySession(id) {
      return { sessionId: id, owner: 'trueopen1u', nextExpectedSequence: 0n, lastActiveHeight: 0n, openPendingCount: 0n, status: 'ACTIVE', sessionKeyExpiryHeight: 0n, sessionKeySpendCap: '0', sessionKeySpent: '0', sessionKeySetHeight: 0n };
    },
    async querySessionNonce() { return { nextSessionNonce: 0n }; },
    async createSession() { return { sessionId: SESSION, owner: 'trueopen1u', nonce: 0n, status: 'MUTATION_STATUS_V1_APPLIED' }; },
    async cancelOrder(i) { cap.cancel = i; return { taskId: TASK, cancelledSequence: i.orderSequence, nextExpectedSequence: i.orderSequence + 1n, status: 'MUTATION_STATUS_V1_APPLIED' }; },
    async updateSessionKey() { throw new Error('unused'); },
  };
}

/** Output is an ordered list of chunks, not one solid block of text. Deliberately split in a way that would be erased if the chunks were merged. */
const OUTPUT_CHUNKS = ['hello ', 'final ', 'output'].map((t) => new TextEncoder().encode(t));
const OUTPUT_TEXT = 'hello final output';
/** Worker service key (a separate key unrelated to the user's identity). */
const WORKER_PRIV = fromHex('0302030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20');
const WORKER_PUB = secp256k1PublicKey(WORKER_PRIV);
const TASK_HASH = `0x${'c'.repeat(64)}`;

/** Builds a sequence of validly signed frames: each frame's mmr_root is the root over the first seq+1 leaves, and the signature is the Worker's raw64. */
function signedFrames(chainId: string, chunks: readonly Uint8Array[] = OUTPUT_CHUNKS) {
  return chunks.map((text, i) => {
    const mmrRoot = mmrPrefixRoot(OUTPUT_MMR_DOMAIN, chunks, i + 1);
    const digest = outputChunkSigningDigest({ dispatchTicketHash,
      chainId,
      taskHash: fromHex(TASK_HASH.slice(2)),
      seq: BigInt(i),
      mmrRoot,
    });
    return {
      dispatchTicketHash,
      seq: BigInt(i),
      text,
      mmrRoot,
      workerSignature: secp256k1.sign(digest, WORKER_PRIV).toCompactRawBytes(),
      attachment: new Uint8Array(),
      attachmentSignature: new Uint8Array(),
    };
  });
}

/** A Worker-signed Fin for the given last frame (finish_reason defaults to EOS_TOKEN). */
function signFin(chainId: string, last: { seq: bigint; mmrRoot: Uint8Array }, finishReason = 1) {
  return {
    dispatchTicketHash,
    finalSeq: last.seq,
    outputMmrRoot: last.mmrRoot,
    finishReason,
    workerSignature: secp256k1
      .sign(
        outputFinSigningDigest({ dispatchTicketHash, chainId, taskHash: fromHex(TASK_HASH.slice(2)), finalSeq: last.seq, outputMmrRoot: last.mmrRoot, finishReason }),
        WORKER_PRIV,
      )
      .toCompactRawBytes(),
  };
}

function fakeTransport(cap: { submitted?: unknown; fetch?: unknown; prepare?: unknown; events?: unknown; subscribe?: unknown; ack?: AckOutputRequest } = {}): Transport {
  return createRouterTransport(({ service }) => {
    service(IngressAPI, {
      getTaskStatus() {
        return { state: 'PENDING', stage: 'ASSIGN', setId: 'set-1', updatedAt: 0n, taskPhase: 'ASSIGN_RANDOMNESS_PENDING' };
      },
      prepareChallenge(req: PrepareChallengeRequest) {
        cap.prepare = req;
        return { challengeOpen: true, challengeCloseHeight: 999n, requiredEvidence: [], estimatedBond: { denom: 'utrueopen', amount: '5' }, estimatedGas: 21000n };
      },
      async *getTaskEvents(req: GetTaskEventsRequest) {
        cap.events = req;
        yield { cursor: '1', state: 'VERIFYING', taskPhase: 'OPEN_VERIFY', eventCode: 'OPEN_VERIFY_ACCEPTED', chainHeight: 100n };
      },
      async *subscribeOutput(req: SubscribeOutputRequest) {
        cap.subscribe = req;
        const frames = signedFrames('trueopen-devnet-1');
        // resume_after_seq semantics: only replay frames whose seq is strictly greater than it.
        // v0.2.0 makes the field explicitly optional; absent means replay from the beginning.
        const cursor = req.resumeAfterSeq ?? 0n;
        const replay = cursor > 0n || frames.length === 0 ? frames.filter((f) => f.seq > cursor) : frames;
        for (const f of replay) yield { frame: { case: 'chunk' as const, value: f } };
        const last = frames[frames.length - 1]!;
        yield { frame: { case: 'fin' as const, value: signFin('trueopen-devnet-1', last) } };
      },
      ackOutput(req: AckOutputRequest) {
        cap.ack = req;
        return { acked: true, alreadyAcked: false, ackedAt: 30n };
      },
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
    } as any);
  });
}

function makeClient(chainCap = {}, ingressCap = {}): TrueOpenClient {
  return new TrueOpenClient({
    chainId: 'trueopen-devnet-1', userAddress: USER, wallet, signatureChainId: 424242n,
    chain: fakeChain(chainCap), ingressTransport: fakeTransport(ingressCap),
    nonce: () => new Uint8Array(32).fill(1), expiry: () => 1893456000000n,
  });
}

function scriptedStreamTransport(
  // The test script only fills in business fields; the $typeName required by Connect's generated types is handled by the real codec.
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  script: (req: SubscribeOutputRequest) => AsyncIterable<any>,
  cap: { subscribes?: SubscribeOutputRequest[]; ack?: AckOutputRequest } = {},
): Transport {
  return createRouterTransport(({ service }) => {
    service(IngressAPI, {
      async *resumeOutput(req: SubscribeOutputRequest) {
        (cap.subscribes ??= []).push(req);
        for await (const frame of script(req)) yield { frame };
      },
      async *subscribeOutput(req: SubscribeOutputRequest) {
        (cap.subscribes ??= []).push(req);
        yield* script(req);
      },
      ackOutput(req: AckOutputRequest) {
        cap.ack = req;
        return { acked: true, alreadyAcked: false, ackedAt: 30n };
      },
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
    } as any);
  });
}

function makeClientWithTransport(transport: Transport): TrueOpenClient {
  return new TrueOpenClient({
    chainId: 'trueopen-devnet-1', userAddress: USER, wallet, signatureChainId: 424242n,
    chain: fakeChain(), ingressTransport: transport,
    nonce: () => new Uint8Array(32).fill(1), expiry: () => 1893456000000n,
  });
}

describe('TrueOpenClient facade', () => {
  it('watchTask streams events', async () => {
    const events = [];
    for await (const ev of makeClient().watchTask(SESSION, TASK, '0')) events.push(ev);
    expect(events).toHaveLength(1);
    expect(events[0]?.eventCode).toBe('OPEN_VERIFY_ACCEPTED');
  });

  it('prepareChallenge returns a plan', async () => {
    const res = await makeClient().prepareChallenge(SESSION, TASK, 'USER_REVALIDATION');
    expect(res.challengeOpen).toBe(true);
    expect(res.estimatedBond?.amount).toBe('5');
  });

  it('cancelOrder calls the chain without a detached owner signature', async () => {
    const chainCap: { cancel?: unknown } = {};
    const r = await makeClient(chainCap).cancelOrder(SESSION, 5n);
    expect(r.nextExpectedSequence).toBe(6n);
  });

  it('streamOutput verifies each frame signature + root, and reports progress by default once done', async () => {
    const cap: { subscribe?: SubscribeOutputRequest; ack?: AckOutputRequest } = {};
    const got: string[] = [];
    for await (const f of makeClient({}, cap).streamOutput({ dispatchTicketHash: ticketText,
      sessionId: SESSION, taskId: TASK, taskHash: TASK_HASH, workerServicePubKey: WORKER_PUB,
    })) {
      if (f.kind === 'chunk') got.push(f.text);
    }
    expect(got).toEqual(['hello ', 'final ', 'output']);
    expect(got.join('')).toBe(OUTPUT_TEXT);
    expect(cap.subscribe?.taskId).toBe(TASK);
    // last_seq is the sequence number of the last locally verified segment, not the frame count.
    expect(cap.ack?.lastSeq).toBe(2n);
  });

  // ---- Fin carries finish_reason + worker_signature ----
  //
  // An unsigned Fin only proves the prefix received so far is self-consistent, so by default the
  // stream is complete only on a Worker-signed Fin. Accepting unsigned Fins is an explicit opt-in
  // that surfaces the fin as unattested and never acks it. A bad signature is never accepted.

  /** Builds a complete stream; finOverride replaces the terminating frame. */
  function streamWithFin(
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    finOverride: (last: { seq: bigint; mmrRoot: Uint8Array }) => any,
    cap: { subscribes?: SubscribeOutputRequest[]; ack?: AckOutputRequest } = {},
  ): Transport {
    return scriptedStreamTransport(async function* () {
      const frames = signedFrames('trueopen-devnet-1');
      for (const f of frames) yield { frame: { case: 'chunk' as const, value: f } };
      const last = frames[frames.length - 1]!;
      yield { frame: { case: 'fin' as const, value: finOverride(last) } };
    }, cap);
  }

  const signedFin = (last: { seq: bigint; mmrRoot: Uint8Array }, finishReason: number) =>
    signFin('trueopen-devnet-1', last, finishReason);

  const drain = async (c: TrueOpenClient, extra: Record<string, unknown> = {}): Promise<string> => {
    let out = '';
    for await (const f of c.streamOutput({ dispatchTicketHash: ticketText,
      sessionId: SESSION, taskId: TASK, taskHash: TASK_HASH,
      workerServicePubKey: WORKER_PUB, ack: false, maxAttempts: 1, ...extra,
    })) { if (f.kind === 'chunk') out += f.text; }
    return out;
  };

  it('a truncating unsigned Fin is rejected by default and never acked', async () => {
    // The Builder stops after two of the three verified frames and closes with an unsigned Fin
    // that matches that prefix: self-consistent, but nothing says the output ends there.
    const cap: { ack?: AckOutputRequest } = {};
    const c = makeClientWithTransport(scriptedStreamTransport(async function* () {
      const frames = signedFrames('trueopen-devnet-1').slice(0, 2);
      for (const f of frames) yield { frame: { case: 'chunk' as const, value: f } };
      const last = frames[frames.length - 1]!;
      yield { frame: { case: 'fin' as const, value: { dispatchTicketHash, finalSeq: last.seq, outputMmrRoot: last.mmrRoot } } };
    }, cap));
    const kinds: string[] = [];
    await expect((async () => {
      for await (const e of c.streamOutput({ dispatchTicketHash: ticketText,
        sessionId: SESSION, taskId: TASK, taskHash: TASK_HASH, workerServicePubKey: WORKER_PUB, maxAttempts: 1,
      })) kinds.push(e.kind);
    })()).rejects.toMatchObject({
      code: 'DATA_OUTPUT_STREAM_RETRIES_EXHAUSTED',
      message: expect.stringContaining('no worker_signature'),
    });
    expect(kinds).not.toContain('fin');
    expect(cap.ack).toBeUndefined();
  });

  it('a valid signed Fin completes the stream as attested and acks it', async () => {
    const cap: { ack?: AckOutputRequest } = {};
    const c = makeClientWithTransport(streamWithFin((last) => signedFin(last, 1), cap));
    const events = [];
    for await (const e of c.streamOutput({ dispatchTicketHash: ticketText,
      sessionId: SESSION, taskId: TASK, taskHash: TASK_HASH, workerServicePubKey: WORKER_PUB, maxAttempts: 1,
    })) events.push(e);
    expect(events.at(-1)).toEqual({ kind: 'fin', attested: true, finishReason: 1 });
    expect(cap.ack?.lastSeq).toBe(2n);
  });

  it('a signed Fin from a key other than the Worker service key is rejected', async () => {
    const otherPriv = fromHex('0502030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20');
    const c = makeClientWithTransport(streamWithFin((last) => ({
      ...signedFin(last, 1),
      workerSignature: secp256k1
        .sign(outputFinSigningDigest({ dispatchTicketHash,
          chainId: 'trueopen-devnet-1', taskHash: fromHex(TASK_HASH.slice(2)), finalSeq: last.seq, outputMmrRoot: last.mmrRoot, finishReason: 1,
        }), otherPriv)
        .toCompactRawBytes(),
    })));
    await expect(drain(c)).rejects.toMatchObject({ message: expect.stringContaining('did not verify') });
  });

  it("an unsigned Fin is rejected under finSignaturePolicy:'require'", async () => {
    const c = makeClientWithTransport(streamWithFin((last) => ({ dispatchTicketHash, finalSeq: last.seq, outputMmrRoot: last.mmrRoot })));
    // A bad Fin is treated as retryable (the Builder is just replaying the Worker's Fin as-is,
    // so trying a different one might work), so the outer error is RETRIES_EXHAUSTED, with the
    // specific reason in the message.
    await expect(drain(c, { finSignaturePolicy: 'require' })).rejects.toMatchObject({
      code: 'DATA_OUTPUT_STREAM_RETRIES_EXHAUSTED',
      message: expect.stringContaining('no worker_signature'),
    });
  });

  it('a signed Fin is accepted under both policies', async () => {
    for (const policy of ['accept-unsigned', 'require'] as const) {
      const c = makeClientWithTransport(streamWithFin((last) => signedFin(last, 1)));
      await expect(drain(c, { finSignaturePolicy: policy })).resolves.toBe(OUTPUT_TEXT);
    }
  });

  it("a Fin with a bad signature is rejected even under the opt-in 'accept-unsigned' policy", async () => {
    const c = makeClientWithTransport(
      streamWithFin((last) => ({ ...signedFin(last, 1), workerSignature: new Uint8Array(64) })),
    );
    await expect(drain(c, { finSignaturePolicy: 'accept-unsigned' })).rejects.toMatchObject({
      code: 'DATA_OUTPUT_STREAM_RETRIES_EXHAUSTED',
      message: expect.stringContaining('did not verify'),
    });
  });

  it('a valid signature but a tampered finish_reason (the signature covers that field) is rejected', async () => {
    const c = makeClientWithTransport(streamWithFin((last) => ({ ...signedFin(last, 1), finishReason: 3 })));
    await expect(drain(c)).rejects.toMatchObject({
      code: 'DATA_OUTPUT_STREAM_RETRIES_EXHAUSTED',
      message: expect.stringContaining('did not verify'),
    });
  });

  it('an invalid finish_reason is rejected even with a signature (UNSPECIFIED / unknown values fail closed)', async () => {
    for (const reason of [0, 5]) {
      const c = makeClientWithTransport(
        streamWithFin((last) => ({ ...signedFin(last, 1), finishReason: reason })),
      );
      await expect(drain(c)).rejects.toMatchObject({
        code: 'DATA_OUTPUT_STREAM_RETRIES_EXHAUSTED',
        message: expect.stringContaining('did not verify'),
      });
    }
  });

  /** Collect the event kinds in order, plus whatever the terminal event carried. */
  const drainEvents = async (
    c: TrueOpenClient,
    extra: Record<string, unknown> = {},
  ): Promise<{ kinds: string[]; finishReason: FinishReasonV1 | undefined; attested: boolean | undefined }> => {
    const kinds: string[] = [];
    let finishReason: FinishReasonV1 | undefined;
    let attested: boolean | undefined;
    for await (const e of c.streamOutput({ dispatchTicketHash: ticketText,
      sessionId: SESSION, taskId: TASK, taskHash: TASK_HASH,
      workerServicePubKey: WORKER_PUB, ack: false, maxAttempts: 1, ...extra,
    })) {
      kinds.push(e.kind);
      if (e.kind === 'fin') {
        finishReason = e.finishReason;
        attested = e.attested;
      }
    }
    return { kinds, finishReason, attested };
  };

  it('the stream ends with exactly one fin, after every chunk', async () => {
    const c = makeClientWithTransport(streamWithFin((last) => signedFin(last, 1)));
    const { kinds } = await drainEvents(c);
    expect(kinds).toEqual(['chunk', 'chunk', 'chunk', 'fin']);
  });

  it('a signature-verified Fin surfaces its finish_reason', async () => {
    const c = makeClientWithTransport(streamWithFin((last) => signedFin(last, 1)));
    const { finishReason } = await drainEvents(c);
    expect(finishReason).toBe(1);
  });

  // Under the explicit opt-in an unsigned Fin ends the stream, but it must stay
  // distinguishable from "ended normally" and must never report delivery progress.
  it("under the opt-in 'accept-unsigned', an unsigned Fin surfaces as unattested and is never acked", async () => {
    const cap: { ack?: AckOutputRequest } = {};
    const c = makeClientWithTransport(
      streamWithFin((last) => ({ dispatchTicketHash, finalSeq: last.seq, outputMmrRoot: last.mmrRoot }), cap),
    );
    const events = [];
    // ack is left at its default (true): an unattested Fin must still not be acked.
    for await (const e of c.streamOutput({ dispatchTicketHash: ticketText,
      sessionId: SESSION, taskId: TASK, taskHash: TASK_HASH, workerServicePubKey: WORKER_PUB,
      maxAttempts: 1, finSignaturePolicy: 'accept-unsigned',
    })) events.push(e);
    expect(events.map((e) => e.kind)).toEqual(['chunk', 'chunk', 'chunk', 'fin']);
    expect(events.at(-1)).toEqual({ kind: 'fin', attested: false, finishReason: undefined });
    expect(cap.ack).toBeUndefined();
  });

  it("under the opt-in 'accept-unsigned', a signed Fin is still attested and acked", async () => {
    const cap: { ack?: AckOutputRequest } = {};
    const c = makeClientWithTransport(streamWithFin((last) => signedFin(last, 2), cap));
    for await (const e of c.streamOutput({ dispatchTicketHash: ticketText,
      sessionId: SESSION, taskId: TASK, taskHash: TASK_HASH, workerServicePubKey: WORKER_PUB,
      maxAttempts: 1, finSignaturePolicy: 'accept-unsigned',
    })) {
      if (e.kind === 'fin') expect(e).toEqual({ kind: 'fin', attested: true, finishReason: 2 });
    }
    expect(cap.ack?.lastSeq).toBe(2n);
  });

  // The fin is yielded after ackOutput, so a consumer that breaks on it cannot skip the ack:
  // `break` runs the generator's cleanup path and anything after the yield never executes.
  it('acks before yielding fin, so breaking on fin still reports progress', async () => {
    const cap: { ack?: AckOutputRequest } = {};
    const c = makeClientWithTransport(streamWithFin((last) => signedFin(last, 1), cap));
    for await (const e of c.streamOutput({ dispatchTicketHash: ticketText,
      sessionId: SESSION, taskId: TASK, taskHash: TASK_HASH,
      workerServicePubKey: WORKER_PUB, maxAttempts: 1,
    })) {
      if (e.kind === 'fin') break;
    }
    expect(cap.ack?.lastSeq).toBe(2n);
  });

  it('streamOutput does not report progress when ack:false', async () => {
    const cap: { ack?: AckOutputRequest } = {};
    for await (const _ of makeClient({}, cap).streamOutput({ dispatchTicketHash: ticketText,
      sessionId: SESSION, taskId: TASK, taskHash: TASK_HASH, workerServicePubKey: WORKER_PUB, ack: false,
    })) { /* just drain */ }
    expect(cap.ack).toBeUndefined();
  });

  it('streamOutput rejects a bare resumeAfterSeq that has no verifier checkpoint', async () => {
    const cap: { subscribe?: SubscribeOutputRequest } = {};
    const iterator = makeClient({}, cap).streamOutput({ dispatchTicketHash: ticketText,
      sessionId: SESSION, taskId: TASK, taskHash: TASK_HASH,
      workerServicePubKey: WORKER_PUB, resumeAfterSeq: 1n,
    })[Symbol.asyncIterator]();
    await expect(iterator.next()).rejects.toThrow(/checkpoint/);
    expect(cap.subscribe).toBeUndefined();
  });

  it('streamOutput resumes across Builders after a disconnect, strictly dedupes replayed frames, and delivers each only once', async () => {
    const frames = signedFrames('trueopen-devnet-1');
    const capA: { subscribes?: SubscribeOutputRequest[]; ack?: AckOutputRequest } = {};
    const capB: { subscribes?: SubscribeOutputRequest[]; ack?: AckOutputRequest } = {};
    const transportA = scriptedStreamTransport(async function* () {
      yield { frame: { case: 'chunk', value: frames[0]! } };
      throw new Error('connection reset');
    }, capA);
    const transportB = scriptedStreamTransport(async function* () {
      // A bare (implicit-presence) uint64 replays seq=0 on present(0); the SDK must re-verify and dedupe it.
      for (const frame of frames) yield { frame: { case: 'chunk', value: frame } };
      const last = frames[frames.length - 1]!;
      yield { frame: { case: 'fin', value: signFin('trueopen-devnet-1', last) } };
    }, capB);
    const a = makeClientWithTransport(transportA);
    const b = makeClientWithTransport(transportB);
    const checkpoints: bigint[] = [];
    let lastCheckpoint: { fin?: { finalSeq: bigint } } | undefined;
    const got: string[] = [];

    for await (const frame of a.streamOutput({ dispatchTicketHash: ticketText,
      sessionId: SESSION,
      taskId: TASK,
      taskHash: TASK_HASH,
      workerServicePubKey: WORKER_PUB,
      sources: [{ id: 'builder-a', ingress: a.ingress }, { id: 'builder-b', ingress: b.ingress }],
      maxAttempts: 2,
      onCheckpoint: (checkpoint) => { checkpoints.push(checkpoint.mmr.leafCount); lastCheckpoint = checkpoint; },
    })) { if (frame.kind === 'chunk') got.push(frame.text); }

    expect(got).toEqual(['hello ', 'final ', 'output']);
    // One checkpoint per new frame, then one more once the signed Fin verified: it carries the Fin.
    expect(checkpoints).toEqual([1n, 2n, 3n, 3n]);
    expect(lastCheckpoint?.fin?.finalSeq).toBe(2n);
    expect(capA.subscribes).toHaveLength(1);
    expect(capB.subscribes).toHaveLength(1);
    expect(capB.subscribes?.[0]?.resumeAfterSeq).toBe(0n);
    expect(capB.ack?.lastSeq).toBe(2n);
    expect(capA.ack).toBeUndefined();
  });

  it('streamOutput does not deliver a bad frame on a gap in sequence numbers, and resumes from the same checkpoint after switching Builders', async () => {
    const frames = signedFrames('trueopen-devnet-1');
    const transportA = scriptedStreamTransport(async function* () {
      yield { frame: { case: 'chunk', value: frames[0]! } };
      yield { frame: { case: 'chunk', value: frames[2]! } };
    });
    const transportB = scriptedStreamTransport(async function* () {
      for (const frame of frames) yield { frame: { case: 'chunk', value: frame } };
      const last = frames[frames.length - 1]!;
      yield { frame: { case: 'fin', value: signFin('trueopen-devnet-1', last) } };
    });
    const a = makeClientWithTransport(transportA);
    const b = makeClientWithTransport(transportB);
    const got: string[] = [];

    for await (const frame of a.streamOutput({ dispatchTicketHash: ticketText,
      sessionId: SESSION,
      taskId: TASK,
      taskHash: TASK_HASH,
      workerServicePubKey: WORKER_PUB,
      sources: [{ id: 'gap-builder', ingress: a.ingress }, { id: 'good-builder', ingress: b.ingress }],
      maxAttempts: 2,
      ack: false,
    })) { if (frame.kind === 'chunk') got.push(frame.text); }

    expect(got).toEqual(['hello ', 'final ', 'output']);
  });

  it('streamOutput can resume from a persisted checkpoint, delivering only the frames not yet consumed', async () => {
    const frames = signedFrames('trueopen-devnet-1');
    const verifier = new OutputStreamVerifier({ dispatchTicketHash,
      chainId: 'trueopen-devnet-1', taskHash: fromHex(TASK_HASH.slice(2)), workerServicePubKey: WORKER_PUB,
    });
    verifier.accept({ dispatchTicketHash,
      seq: frames[0]!.seq,
      text: frames[0]!.text,
      mmrRoot: frames[0]!.mmrRoot,
      signature: frames[0]!.workerSignature,
    });
    const cap: { subscribes?: SubscribeOutputRequest[] } = {};
    const transport = scriptedStreamTransport(async function* () {
      // Simulates a server with explicit resume_after_seq presence: present(0) only returns seq > 0.
      for (const frame of frames.slice(1)) yield { frame: { case: 'chunk', value: frame } };
      const last = frames[frames.length - 1]!;
      yield { frame: { case: 'fin', value: signFin('trueopen-devnet-1', last) } };
    }, cap);
    const client = makeClientWithTransport(transport);
    const got: string[] = [];
    for await (const frame of client.streamOutput({ dispatchTicketHash: ticketText,
      sessionId: SESSION,
      taskId: TASK,
      taskHash: TASK_HASH,
      workerServicePubKey: WORKER_PUB,
      checkpoint: verifier.checkpoint(),
      resumeAfterSeq: 0n,
      ack: false,
    })) { if (frame.kind === 'chunk') got.push(frame.text); }

    expect(got).toEqual(['final ', 'output']);
    expect(cap.subscribes?.[0]?.resumeAfterSeq).toBe(0n);
  });

  it('confirmOutput produces a confirmed event from the on-chain Receipt root/count/size', () => {
    const frames = signedFrames('trueopen-devnet-1');
    const verifier = new OutputStreamVerifier({ dispatchTicketHash,
      chainId: 'trueopen-devnet-1', taskHash: fromHex(TASK_HASH.slice(2)), workerServicePubKey: WORKER_PUB,
    });
    for (const frame of frames) {
      verifier.accept({ dispatchTicketHash,
        seq: frame.seq,
        text: frame.text,
        mmrRoot: frame.mmrRoot,
        signature: frame.workerSignature,
      });
    }
    const size = OUTPUT_CHUNKS.reduce((total, chunk) => total + BigInt(chunk.length), 0n);
    const event = makeClient().confirmOutput({ dispatchTicketHash: hash32Text(dispatchTicketHash),
      taskId: TASK,
      taskHash: TASK_HASH,
      checkpoint: verifier.checkpoint(),
      receipt: {
        taskId: TASK,
        winnerWorker: 'trueopen1worker',
        inferReceiptHash: 'd'.repeat(64),
        outputHash: hash32Text(frames[frames.length - 1]!.mmrRoot),
        outputSizeBytes: size,
        outputLeafCount: BigInt(frames.length),
        generatedTokenCount: 0n,
      },
    });
    expect(event).toMatchObject({
      type: 'confirmed', taskId: TASK, outputLeafCount: 3n, outputSizeBytes: size,
    });
  });

  it('a different Worker public key fails frame signature verification', async () => {
    const other = secp256k1PublicKey(fromHex('0402030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20'));
    const it = makeClient({}, {}).streamOutput({ dispatchTicketHash: ticketText,
      sessionId: SESSION, taskId: TASK, taskHash: TASK_HASH, workerServicePubKey: other,
    })[Symbol.asyncIterator]();
    await expect(it.next()).rejects.toThrow(/signature invalid/);
  });

  it('flipping one bit in task_hash changes the frame digest and fails signature verification', async () => {
    const it = makeClient({}, {}).streamOutput({ dispatchTicketHash: ticketText,
      sessionId: SESSION, taskId: TASK, taskHash: `0xd${TASK_HASH.slice(3)}`, workerServicePubKey: WORKER_PUB,
    })[Symbol.asyncIterator]();
    await expect(it.next()).rejects.toThrow(/signature invalid/);
  });

  it('a wallet that does not hold userAddress is refused before a request is sent', async () => {
    const cap: { ack?: AckOutputRequest } = {};
    const client = new TrueOpenClient({
      chainId: 'trueopen-devnet-1', userAddress: USER, signatureChainId: 424242n,
      wallet: privateKeyTypedDataSigner(fromHex('02030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2021')),
      chain: fakeChain(), ingressTransport: scriptedStreamTransport(async function* () {}, cap),
      expiry: () => 1893456000000n,
    });
    await expect(client.ingress.ackOutput({ sessionId: SESSION, taskId: TASK, lastSeq: 0n })).rejects.toMatchObject({
      code: 'SDK_LOCAL_SIGNER_ADDRESS_MISMATCH',
    });
    expect(cap.ack).toBeUndefined();
  });
});

describe('TrueOpenClient tool-call views', () => {
  // `<tc>name|args</tc>`: a small marker grammar so the facade wiring is tested apart from hermes.
  const parseCall = (inner: string) => {
    const at = inner.indexOf('|');
    return at < 0 ? undefined : { name: inner.slice(0, at), arguments: inner.slice(at + 1) };
  };
  const newState = () => createMarkerStreamState({ startMarker: '<tc>', endMarker: '</tc>', parseCall });
  // Both paths run the same state machine, as a real parser's must agree.
  const markerParser = (name: string): ToolCallParser => ({
    name,
    version: 1,
    createStreamState: newState,
    parseComplete(text: string) {
      const state = newState();
      const events = [...state.push(text), ...state.finish()];
      return {
        role: 'assistant',
        content: events.flatMap((e) => (e.kind === 'content' ? [e.text] : [])).join(''),
        toolCalls: events.flatMap((e) => (e.kind === 'tool-call-provisional' ? [e.call] : [])),
      };
    },
  });

  // The start marker is split between the two frames, so a per-frame parse would find neither.
  const toolCallChunks = ['weather <t', 'c>get_weather|{"city":"London"}</tc> done'].map((t) => new TextEncoder().encode(t));
  const toolCallTransport = (): Transport =>
    scriptedStreamTransport(async function* () {
      const built = signedFrames('trueopen-devnet-1', toolCallChunks);
      for (const f of built) yield { frame: { case: 'chunk' as const, value: f } };
      yield { frame: { case: 'fin' as const, value: signFin('trueopen-devnet-1', built[built.length - 1]!) } };
    });

  const drain = async (p: { parser: ToolCallParser } | { toolCallParser: ParserRef }): Promise<AssistantStreamEvent[]> => {
    const events: AssistantStreamEvent[] = [];
    for await (const e of makeClientWithTransport(toolCallTransport()).streamAssistantMessage({ dispatchTicketHash: ticketText,
      sessionId: SESSION,
      taskId: TASK,
      taskHash: TASK_HASH,
      workerServicePubKey: WORKER_PUB,
      ...('parser' in p ? p : { ...p, registry: createToolCallRegistry([{ parser: markerParser('hermes'), conformance: 'vector-verified' }]) }),
    })) {
      events.push(e);
    }
    return events;
  };
  const text = (events: AssistantStreamEvent[]) => events.map((e) => (e.kind === 'content' ? e.text : '')).join('');

  it('streamAssistantMessage derives provisional calls over the verified frame stream', async () => {
    const events = await drain({ parser: markerParser('test-markers') });
    expect(events).toEqual([
      { kind: 'content', text: 'weather ' },
      { kind: 'tool-call-provisional', call: { name: 'get_weather', arguments: '{"city":"London"}' } },
      { kind: 'content', text: ' done' },
    ]);
    // Nothing executable came out of the stream: that requires confirmAssistantMessage.
    expect(events.some((e) => 'confirmation' in e)).toBe(false);
  });

  it('resolves the profile parser and yields a provisional call when it is vector-verified', async () => {
    expect(await drain({ toolCallParser: { name: 'hermes', version: 1 } })).toContainEqual({
      kind: 'tool-call-provisional',
      call: { name: 'get_weather', arguments: '{"city":"London"}' },
    });
  });

  it('splits the reasoning off the stream before tool parsing when the profile pins a reasoning parser', async () => {
    const chunks = ['<thi', 'nk>\nmaybe <tc>rm|{}</tc>\n</think>\n\nweather <tc>get_weather|{"city":"London"}</tc>'].map((t) => new TextEncoder().encode(t));
    const transport = scriptedStreamTransport(async function* () {
      const built = signedFrames('trueopen-devnet-1', chunks);
      for (const f of built) yield { frame: { case: 'chunk' as const, value: f } };
      yield { frame: { case: 'fin' as const, value: signFin('trueopen-devnet-1', built[built.length - 1]!) } };
    });
    const events: AssistantStreamEvent[] = [];
    for await (const e of makeClientWithTransport(transport).streamAssistantMessage({ dispatchTicketHash: ticketText,
      sessionId: SESSION, taskId: TASK, taskHash: TASK_HASH, workerServicePubKey: WORKER_PUB,
      toolCallParser: { name: 'hermes', version: 1 },
      registry: createToolCallRegistry([{ parser: markerParser('hermes'), conformance: 'vector-verified' }]),
      reasoningParser: { name: 'qwen3', version: 1 },
    })) {
      events.push(e);
    }
    expect(events.filter((e) => e.kind === 'reasoning').map((e) => (e.kind === 'reasoning' ? e.text : '')).join('')).toBe('maybe <tc>rm|{}</tc>');
    expect(events.flatMap((e) => (e.kind === 'tool-call-provisional' ? [e.call.name] : []))).toEqual(['get_weather']);
  });

  describe('confirmAssistantMessage resolves the profile parsers like the other views', () => {
    // The model drafts a call while reasoning, then makes a different one.
    const OUTPUT = '<think>\nmaybe <tc>rm|{}</tc>\n</think>\n\n<tc>get_weather|{"city":"London"}</tc>';
    const chunks = [OUTPUT.slice(0, 20), OUTPUT.slice(20)].map((t) => new TextEncoder().encode(t));
    const confirm = (extra: Record<string, unknown>) => {
      const frames = signedFrames('trueopen-devnet-1', chunks);
      const verifier = new OutputStreamVerifier({ dispatchTicketHash, chainId: 'trueopen-devnet-1', taskHash: fromHex(TASK_HASH.slice(2)), workerServicePubKey: WORKER_PUB });
      for (const f of frames) verifier.accept({ dispatchTicketHash: f.dispatchTicketHash, seq: f.seq, text: f.text, mmrRoot: f.mmrRoot, signature: f.workerSignature });
      return makeClient().confirmAssistantMessage({
        dispatchTicketHash: ticketText,
        taskId: TASK,
        taskHash: TASK_HASH,
        checkpoint: verifier.checkpoint(),
        receipt: {
          taskId: TASK, winnerWorker: 'trueopen1worker', inferReceiptHash: `0x${'d'.repeat(64)}`,
          outputHash: hash32Text(frames[frames.length - 1]!.mmrRoot),
          outputSizeBytes: BigInt(new TextEncoder().encode(OUTPUT).length), outputLeafCount: BigInt(frames.length), generatedTokenCount: 0n,
        },
        ...extra,
      } as never);
    };
    const registry = createToolCallRegistry([{ parser: markerParser('hermes'), conformance: 'vector-verified' }]);

    it('with the profile parsers, a call drafted inside the reasoning is not executable', () => {
      const m = confirm({ toolCallParser: { name: 'hermes', version: 1 }, registry, reasoningParser: { name: 'qwen3', version: 1 } });
      expect(m.toolCalls.map((c) => c.name)).toEqual(['get_weather']);
      expect(m.reasoningContent).toBe('maybe <tc>rm|{}</tc>');
      expect(m.confirmation.type).toBe('confirmed');
    });

    it('a pinned reasoning parser that does not resolve takes the tool parser with it (TOOL_CALL_PARSER_V1, Support)', () => {
      // Unknown to this build, or registered unverified without the caller's opt-in.
      const unverifiedQwen3 = createReasoningRegistry([{ parser: qwen3ReasoningParser, conformance: 'unverified' }]);
      for (const extra of [
        { reasoningParser: { name: 'unknown', version: 1 }, allowUnverified: true },
        { reasoningParser: { name: 'qwen3', version: 1 }, reasoningRegistry: unverifiedQwen3 },
      ]) {
        const m = confirm({ toolCallParser: { name: 'hermes', version: 1 }, registry, ...extra });
        expect(m.toolCalls).toEqual([]);
        expect(m.content).toBe(OUTPUT);
        expect(m.reasoningContent).toBeUndefined();
      }
    });

    it('no reasoning parser pinned leaves the tool parser in use', () => {
      const m = confirm({ toolCallParser: { name: 'hermes', version: 1 }, registry, reasoningParser: { name: '', version: 0 } });
      expect(m.toolCalls.map((c) => c.name)).toEqual(['rm', 'get_weather']);
    });

    it('a tool parser that does not resolve yields no executable calls', () => {
      const m = confirm({ toolCallParser: { name: 'unknown', version: 1 }, registry, reasoningParser: { name: 'qwen3', version: 1 } });
      expect(m.toolCalls).toEqual([]);
      expect(m.reasoningContent).toBe('maybe <tc>rm|{}</tc>');
    });

    it('agrees with what streamAssistantMessage yielded for the same output', async () => {
      const opts = { toolCallParser: { name: 'hermes', version: 1 }, registry, reasoningParser: { name: 'qwen3', version: 1 } };
      const transport = scriptedStreamTransport(async function* () {
        const built = signedFrames('trueopen-devnet-1', chunks);
        for (const f of built) yield { frame: { case: 'chunk' as const, value: f } };
        yield { frame: { case: 'fin' as const, value: signFin('trueopen-devnet-1', built[built.length - 1]!) } };
      });
      const streamed: string[] = [];
      for await (const e of makeClientWithTransport(transport).streamAssistantMessage({ dispatchTicketHash: ticketText,
        sessionId: SESSION, taskId: TASK, taskHash: TASK_HASH, workerServicePubKey: WORKER_PUB, ...opts,
      })) {
        if (e.kind === 'tool-call-provisional') streamed.push(e.call.name);
      }
      expect(confirm(opts).toolCalls.map((c) => c.name)).toEqual(streamed);
    });

    it('qwen3_coder@1 arguments are JSON strings: no tool schema is read (wire #46)', () => {
      const CODER = '<tool_call>\n<function=f>\n<parameter=n>\n5\n</parameter>\n</function>\n</tool_call>';
      const coderChunks = [CODER.slice(0, 15), CODER.slice(15)].map((t) => new TextEncoder().encode(t));
      const frames = signedFrames('trueopen-devnet-1', coderChunks);
      const verifier = new OutputStreamVerifier({ dispatchTicketHash, chainId: 'trueopen-devnet-1', taskHash: fromHex(TASK_HASH.slice(2)), workerServicePubKey: WORKER_PUB });
      for (const f of frames) verifier.accept({ dispatchTicketHash: f.dispatchTicketHash, seq: f.seq, text: f.text, mmrRoot: f.mmrRoot, signature: f.workerSignature });
      const m = makeClient().confirmAssistantMessage({
        dispatchTicketHash: ticketText,
        taskId: TASK,
        taskHash: TASK_HASH,
        checkpoint: verifier.checkpoint(),
        receipt: {
          taskId: TASK, winnerWorker: 'trueopen1worker', inferReceiptHash: `0x${'d'.repeat(64)}`,
          outputHash: hash32Text(frames[frames.length - 1]!.mmrRoot),
          outputSizeBytes: BigInt(new TextEncoder().encode(CODER).length), outputLeafCount: BigInt(frames.length), generatedTokenCount: 0n,
        },
        toolCallParser: { name: 'qwen3_coder', version: 1 },
      });
      expect(m.toolCalls).toEqual([{ name: 'f', arguments: '{"n":"5"}' }]);
    });
  });

  it('streamAssistantMessage yields qwen3_coder@1 arguments as JSON strings', async () => {
    const CODER = '<tool_call>\n<function=f>\n<parameter=n>\n5\n</parameter>\n</function>\n</tool_call>';
    const chunks = [CODER.slice(0, 15), CODER.slice(15)].map((t) => new TextEncoder().encode(t));
    const calls = async (): Promise<string[]> => {
      const transport = scriptedStreamTransport(async function* () {
        const built = signedFrames('trueopen-devnet-1', chunks);
        for (const f of built) yield { frame: { case: 'chunk' as const, value: f } };
        yield { frame: { case: 'fin' as const, value: signFin('trueopen-devnet-1', built[built.length - 1]!) } };
      });
      const out: string[] = [];
      for await (const e of makeClientWithTransport(transport).streamAssistantMessage({ dispatchTicketHash: ticketText,
        sessionId: SESSION, taskId: TASK, taskHash: TASK_HASH, workerServicePubKey: WORKER_PUB,
        toolCallParser: { name: 'qwen3_coder', version: 1 },
      })) {
        if (e.kind === 'tool-call-provisional') out.push(e.call.arguments);
      }
      return out;
    };
    expect(await calls()).toEqual(['{"n":"5"}']);
  });

  it('degrades to content-only when the profile pins no parser, or one the registry lacks', async () => {
    for (const toolCallParser of [{ name: '', version: 0 }, { name: 'unknown-parser', version: 1 }]) {
      const events = await drain({ toolCallParser });
      expect(events.every((e) => e.kind === 'content')).toBe(true);
      expect(text(events)).toBe('weather <tc>get_weather|{"city":"London"}</tc> done');
    }
  });
});
