import { describe, it, expect } from 'vitest';
import { secp256k1 } from '@noble/curves/secp256k1';
import { verifyDispatchResultHeader } from '../../src/output/dispatch-proof';
import type { VerifyDispatchResultHeaderParams } from '../../src/output/dispatch-proof';
import { DispatchDrawCache, dispatchVrfAlpha, verifyDispatchVrf } from '../../src/output/dispatch-draw';
import { hash32Text } from '../../src/codec/hash32';
import { fromHex } from '../../src/util/bytes';
import { DRAW_MODEL_ID, DRAW_PROFILE_VERSION, WIRE_VECTOR_PRIV, wireVectorHeader } from '../helpers/dispatch-draw-fixture';

// An in-process timing of the dispatch draw check, against the in-memory reader with zero
// latency (so the numbers are CPU only). Not part of the normal run:
//   TRUEOPEN_BENCH=1 npx vitest run test/unit/dispatch-draw-bench.test.ts

const quantile = (sorted: readonly number[], q: number): number => sorted[Math.min(sorted.length - 1, Math.floor(q * sorted.length))]!;
const summary = (samples: number[]): string => {
  const sorted = [...samples].sort((a, b) => a - b);
  return `p50 ${quantile(sorted, 0.5).toFixed(3)} ms, p95 ${quantile(sorted, 0.95).toFixed(3)} ms (n=${sorted.length})`;
};

describe.skipIf(process.env['TRUEOPEN_BENCH'] !== '1')('dispatch draw timing', () => {
  it('reports one VRF verification and the header verification with cold and warm caches', async () => {
    const fx = wireVectorHeader();
    const header = fx.header();
    const ticket = header.winnerTicket!;
    const chain = fx.chain();
    const key = (await chain.reader.getBuilderVrfKey(fx.target.builder)).activeVrfPubKey;
    const beacon = await chain.reader.getBeacon(ticket.referenceHeight);
    const alpha = dispatchVrfAlpha({
      chainId: fx.order.chainId, epoch: ticket.vrfEpoch, epochSeed: fromHex(beacon.randomnessHex),
      sessionId: fx.order.sessionId, orderSequence: fx.order.orderSequence,
    });
    const binding = (pt: string, addr: string) => ({
      participantType: pt, operatorAddress: addr, serviceAddress: addr, servicePubKey: secp256k1.getPublicKey(WIRE_VECTOR_PRIV, true),
      status: 'ACTIVE', serviceAuthorizationNonce: 1n,
    });
    const keys = { getCurrentServiceKey: async (pt: string, addr: string) => binding(pt, addr) } as VerifyDispatchResultHeaderParams['keys'];
    const params = (drawCache?: DispatchDrawCache): VerifyDispatchResultHeaderParams => ({
      chainId: fx.order.chainId, sessionId: hash32Text(fx.order.sessionId), taskId: hash32Text(header.taskId), taskHash: hash32Text(ticket.taskHash),
      builders: [fx.target.builder], keys, earliestSubmitHeight: fx.order.earliestSubmitHeight, orderSequence: fx.order.orderSequence,
      modelId: DRAW_MODEL_ID, profileVersion: DRAW_PROFILE_VERSION, draw: chain.reader, ...(drawCache !== undefined ? { drawCache } : {}),
    });

    // Warm up the JIT and noble's precomputed tables.
    for (let i = 0; i < 30; i++) {
      expect(verifyDispatchVrf(key, alpha, ticket.vrfProof, ticket.vrfOutput)).toBe(true);
      await verifyDispatchResultHeader(header, params());
    }

    const rounds = 300;
    const vrfOnly: number[] = [];
    for (let i = 0; i < rounds; i++) {
      const t = performance.now();
      verifyDispatchVrf(key, alpha, ticket.vrfProof, ticket.vrfOutput);
      vrfOnly.push(performance.now() - t);
    }
    // Cold: a new cache per header, so every read is made and the VRF is verified.
    const cold: number[] = [];
    for (let i = 0; i < rounds; i++) {
      const t = performance.now();
      await verifyDispatchResultHeader(header, params(new DispatchDrawCache()));
      cold.push(performance.now() - t);
    }
    // Warm reads: the reads are cached, the ticket is not (another order of the same epoch).
    const warmReads: number[] = [];
    for (let i = 0; i < rounds; i++) {
      const cache = new DispatchDrawCache();
      const reads = cache.reader(chain.reader);
      await Promise.all([
        reads.getEpochLengthBlocks(), reads.getBeacon(ticket.referenceHeight), reads.getBuilderVrfKey(fx.target.builder),
        reads.getCandidatePoolSnapshot(hash32Text(ticket.candidatePoolSnapshotId)),
        reads.getCandidatePoolSnapshotMember(hash32Text(ticket.candidatePoolSnapshotId), fx.target.operator, DRAW_MODEL_ID, DRAW_PROFILE_VERSION),
      ]);
      const t = performance.now();
      await verifyDispatchResultHeader(header, params(cache));
      warmReads.push(performance.now() - t);
    }
    // Warm: the same ticket again (a re-sent header): no read, no VRF.
    const warm: number[] = [];
    const cache = new DispatchDrawCache();
    await verifyDispatchResultHeader(header, params(cache));
    for (let i = 0; i < rounds; i++) {
      const t = performance.now();
      await verifyDispatchResultHeader(header, params(cache));
      warm.push(performance.now() - t);
    }
    const lines = [
      `one VRF verification (proof + output reduction): ${summary(vrfOnly)}`,
      `header verification, cold caches (5 reads + VRF + 3 signatures): ${summary(cold)}`,
      `header verification, warm reads, new ticket (VRF + 3 signatures): ${summary(warmReads)}`,
      `header verification, warm ticket (3 signatures only): ${summary(warm)}`,
    ];
    console.log(`\n${lines.join('\n')}\n`);
    expect(warm.length).toBe(rounds);
  });
});
