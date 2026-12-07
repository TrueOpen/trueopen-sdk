import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { create } from '@bufbuild/protobuf';
import { DispatchTicketV1Schema } from '../../src/gen/task/v1/dispatch_pb.js';
import type { DispatchTicketV1 } from '../../src/gen/task/v1/dispatch_pb.js';
import {
  DispatchDrawCache,
  DOMAIN_DISPATCH_VRF_INPUT_V1,
  dispatchEpochOf,
  dispatchVrfAlpha,
  dispatchVrfInputPreimage,
  resolveDispatchEpochSeed,
  verifyDispatchDraw,
  verifyDispatchVrf,
} from '../../src/output/dispatch-draw';
import type { VerifyDispatchDrawParams } from '../../src/output/dispatch-draw';
import { dispatchTicketDigest } from '../../src/output/dispatch-proof';
import { hash32Text } from '../../src/codec/hash32';
import { bytesToBase64 } from '../../src/codec/wire';
import { HubReader } from '../../src/transport/hub-reader';
import type { FetchLike } from '../../src/transport/rest-chain-reader';
import { fromHex, toHex } from '../../src/util/bytes';
import { ecvrfPublicKey } from '../helpers/ecvrf-prove';
import {
  DRAW_EPOCH_LENGTH, DRAW_MODEL_ID, DRAW_PROFILE_VERSION, DRAW_VRF_SEED, drawChain, drawTicketFields, proposerBeacon, seedDrawChain,
} from '../helpers/dispatch-draw-fixture';
import type { DrawChain, DrawOrder, DrawTarget } from '../helpers/dispatch-draw-fixture';

interface WireVector {
  readonly name: string;
  readonly domain: string;
  readonly digest_hex: string;
  readonly preimage_hex: string;
  readonly fields: { readonly name: string; readonly value?: number; readonly utf8?: string; readonly hex?: string }[];
}
const wire = JSON.parse(readFileSync('third_party/wire/testdata/v1/task/dispatch_v1.json', 'utf8')) as {
  vectors: WireVector[];
  vrf: { alpha_hex: string; proof_hex: string; public_key_hex: string; randomness_hex: string };
  epoch_seed_derivation: {
    alpha_hex: string; alpha_vector: string; beacon_height: number; beacon_randomness_hex: string; beacon_verified: boolean;
    earliest_submit_height: number; epoch: number; epoch_length_blocks: number; epoch_seed_hex: string; epoch_start_height: number; vrf_proof_hex: string;
  };
};

describe('dispatch VRF input and epoch seed match wire vectors', () => {
  const v = wire.vectors.find((x) => x.name === 'task_v1_dispatchvrfinputv1')!;
  const field = (name: string) => v.fields.find((f) => f.name === name)!;
  const input = {
    chainId: field('chain_id').utf8!,
    epoch: BigInt(field('epoch').value!),
    epochSeed: fromHex(field('epoch_seed').hex!),
    sessionId: fromHex(field('session_id').hex!),
    orderSequence: BigInt(field('order_sequence').value!),
  };

  it('DispatchVrfInputV1 preimage and digest', () => {
    expect(v.domain).toBe(DOMAIN_DISPATCH_VRF_INPUT_V1);
    expect(toHex(dispatchVrfInputPreimage(input))).toBe(v.preimage_hex);
    expect(toHex(dispatchVrfAlpha(input))).toBe(v.digest_hex);
    // Every field is in the input: changing any one changes alpha.
    expect(toHex(dispatchVrfAlpha({ ...input, chainId: `${input.chainId}x` }))).not.toBe(v.digest_hex);
    expect(toHex(dispatchVrfAlpha({ ...input, epoch: input.epoch + 1n }))).not.toBe(v.digest_hex);
    expect(toHex(dispatchVrfAlpha({ ...input, epochSeed: new Uint8Array(32) }))).not.toBe(v.digest_hex);
    expect(toHex(dispatchVrfAlpha({ ...input, sessionId: new Uint8Array(32) }))).not.toBe(v.digest_hex);
    expect(toHex(dispatchVrfAlpha({ ...input, orderSequence: input.orderSequence + 1n }))).not.toBe(v.digest_hex);
    expect(() => dispatchVrfAlpha({ ...input, epochSeed: new Uint8Array(31) })).toThrow(/32-byte/);
  });

  it('epoch_seed_derivation: order height to epoch, seed, alpha and proof', () => {
    const d = wire.epoch_seed_derivation;
    expect(d.alpha_vector).toBe(v.name);
    expect(d.beacon_verified).toBe(true);
    const beacon = proposerBeacon(BigInt(d.beacon_height), fromHex(d.beacon_randomness_hex));
    const seed = resolveDispatchEpochSeed(BigInt(d.earliest_submit_height), BigInt(d.epoch_length_blocks), beacon);
    expect(seed.epoch).toBe(BigInt(d.epoch));
    expect(seed.referenceHeight).toBe(BigInt(d.epoch_start_height));
    expect(toHex(seed.seed)).toBe(d.epoch_seed_hex);
    const alpha = dispatchVrfAlpha({ ...input, epoch: seed.epoch, epochSeed: seed.seed });
    expect(toHex(alpha)).toBe(d.alpha_hex);
    expect(d.alpha_hex).toBe(wire.vrf.alpha_hex);
    expect(verifyDispatchVrf(fromHex(wire.vrf.public_key_hex), alpha, fromHex(d.vrf_proof_hex), fromHex(wire.vrf.randomness_hex))).toBe(true);
  });

  it('an epoch has a seed only from the verified proposer-VRF beacon of its first height', () => {
    const randomness = new Uint8Array(32).fill(3);
    const ok = proposerBeacon(200n, randomness);
    expect(resolveDispatchEpochSeed(299n, 100n, ok)).toMatchObject({ epoch: 2n, referenceHeight: 200n });
    expect(resolveDispatchEpochSeed(200n, 100n, ok)).toMatchObject({ epoch: 2n, referenceHeight: 200n });
    const refused = { code: 'DATA_OUTPUT_DISPATCH_VRF_SEED_UNAVAILABLE' };
    // The next epoch needs its own beacon.
    expect(() => resolveDispatchEpochSeed(300n, 100n, ok)).toThrow(expect.objectContaining(refused));
    expect(() => resolveDispatchEpochSeed(250n, 100n, proposerBeacon(201n, randomness))).toThrow(expect.objectContaining(refused));
    expect(() => resolveDispatchEpochSeed(250n, 100n, { ...ok, sourceTag: 'placeholder_blockhash_v1', verified: false })).toThrow(expect.objectContaining(refused));
    expect(() => resolveDispatchEpochSeed(250n, 100n, { ...ok, sourceTag: 'placeholder_blockhash_v1' })).toThrow(expect.objectContaining(refused));
    expect(() => resolveDispatchEpochSeed(250n, 100n, { ...ok, verified: false })).toThrow(expect.objectContaining(refused));
    expect(() => resolveDispatchEpochSeed(250n, 100n, { ...ok, randomnessHex: '' })).toThrow(expect.objectContaining(refused));
    expect(() => resolveDispatchEpochSeed(250n, 100n, { ...ok, randomnessHex: ok.randomnessHex.toUpperCase().replace(/0/g, 'A') })).toThrow(expect.objectContaining(refused));
    // Epoch zero has no seed, whatever beacon is offered.
    expect(() => resolveDispatchEpochSeed(99n, 100n, proposerBeacon(0n, randomness))).toThrow(expect.objectContaining(refused));
    expect(() => dispatchEpochOf(0n, 100n)).toThrow(expect.objectContaining(refused));
    expect(() => dispatchEpochOf(100n, 0n)).toThrow(expect.objectContaining(refused));
    expect(() => dispatchEpochOf(1n << 63n, 100n)).toThrow(expect.objectContaining(refused));
    expect(dispatchEpochOf(100n, 100n)).toEqual({ epoch: 1n, referenceHeight: 100n });
  });
});

const CHAIN_ID = 'trueopen-devnet-1';
const BUILDER = 'trueopen1rfjz7r3u8t65teavh5utquj3kwvsj983p3jclz';
const WORKER = 'trueopen1wltmkp6cpvulh9ya7z0hhw0cpgwsvsdccd5man';
const h32 = (b: number): Uint8Array => new Uint8Array(32).fill(b);
const ORDER: DrawOrder = { chainId: CHAIN_ID, sessionId: h32(0xb7), orderSequence: 5n, earliestSubmitHeight: 250n };
const EPOCH_SEED = h32(0x5e);
const TARGET: DrawTarget = { builder: BUILDER, snapshotId: h32(9), operator: WORKER, slot: 4, slotVersion: 2n };
const SNAPSHOT = hash32Text(TARGET.snapshotId);
const MEMBER_KEY = `${SNAPSHOT}/${WORKER}/${DRAW_MODEL_ID}/${DRAW_PROFILE_VERSION}`;

function makeTicket(over: Partial<DispatchTicketV1> = {}, order: DrawOrder = ORDER): DispatchTicketV1 {
  const ticket = create(DispatchTicketV1Schema, {
    schemaVersion: 1, chainId: order.chainId, taskId: h32(1), taskHash: h32(2), sessionId: order.sessionId, orderSequence: order.orderSequence,
    builderAddress: BUILDER, candidatePoolSnapshotId: TARGET.snapshotId, ...drawTicketFields(order, EPOCH_SEED),
    rosterHash: h32(7), handraiseRootDigest: h32(6), dispatchRound: 1, rank: 1,
    target: { candidatePoolSnapshotId: TARGET.snapshotId, slot: TARGET.slot, slotVersion: TARGET.slotVersion, operatorAddress: WORKER },
    acceptDeadlineMs: 500n, inputHash: h32(5), boundChangeHeight: 10n, serviceAuthorizationNonce: 1n,
  });
  return Object.assign(ticket, over);
}

/** The ticket's digest; a ticket too malformed to have one (which the header check refuses first) gets a fixed name. */
const ticketHashOf = (ticket: DispatchTicketV1): Uint8Array => {
  try {
    return dispatchTicketDigest(ticket);
  } catch {
    return new Uint8Array(32);
  }
};

function setup(order: DrawOrder = ORDER) {
  const chain = drawChain();
  seedDrawChain(chain, order, EPOCH_SEED, TARGET);
  const params = (ticket: DispatchTicketV1, over: Partial<VerifyDispatchDrawParams> = {}): VerifyDispatchDrawParams => ({
    chainId: order.chainId, sessionId: hash32Text(order.sessionId), ticketHash: ticketHashOf(ticket),
    orderSequence: order.orderSequence, earliestSubmitHeight: order.earliestSubmitHeight, modelId: DRAW_MODEL_ID, profileVersion: DRAW_PROFILE_VERSION,
    reader: chain.reader, ...over,
  });
  return { chain, params };
}

const verify = (chain: { params: ReturnType<typeof setup>['params'] }, ticket: DispatchTicketV1, over: Partial<VerifyDispatchDrawParams> = {}): Promise<void> =>
  verifyDispatchDraw(ticket, chain.params(ticket, over));

describe('verifyDispatchDraw', () => {
  it('does not keep a snapshot header that is not yet active', async () => {
    const refused = { code: 'DATA_OUTPUT_DISPATCH_TARGET_NOT_IN_POOL', message: expect.stringMatching(/is not a published snapshot/) };
    const ready = { snapshotId: SNAPSHOT, epoch: 2n, status: 'CANDIDATE_POOL_SNAPSHOT_STATUS_READY' };
    const active = { ...ready, status: 'CANDIDATE_POOL_SNAPSHOT_STATUS_ACTIVE' };
    const snapshotReads = (c: DrawChain): number => c.reads.filter((r) => r === `snapshot:${SNAPSHOT}`).length;

    // Read as READY just before its epoch starts, then as ACTIVE: the second ticket passes.
    const s = setup();
    const cache = new DispatchDrawCache();
    s.chain.snapshots.set(SNAPSHOT, ready);
    await expect(verify(s, makeTicket(), { cache })).rejects.toMatchObject(refused);
    s.chain.snapshots.set(SNAPSHOT, active);
    await expect(verify(s, makeTicket(), { cache })).resolves.toBeUndefined();
    expect(snapshotReads(s.chain)).toBe(2);
    // An ACTIVE header is kept.
    await expect(verify(s, makeTicket({ rank: 1 }), { cache })).resolves.toBeUndefined();
    expect(snapshotReads(s.chain)).toBe(2);

    // The verification fails earlier, for another reason (no beacon yet), while the snapshot read
    // answers READY: that answer must not be left behind either.
    const early = setup();
    const earlyCache = new DispatchDrawCache();
    const beacon = early.chain.beacons.get(200n)!;
    early.chain.beacons.delete(200n);
    early.chain.snapshots.set(SNAPSHOT, ready);
    await expect(verify(early, makeTicket(), { cache: earlyCache })).rejects.toMatchObject({ code: 'DATA_OUTPUT_DISPATCH_VRF_SEED_UNAVAILABLE' });
    await new Promise((r) => setTimeout(r, 0));
    early.chain.beacons.set(200n, beacon);
    early.chain.snapshots.set(SNAPSHOT, active);
    await expect(verify(early, makeTicket(), { cache: earlyCache })).resolves.toBeUndefined();
    expect(snapshotReads(early.chain)).toBe(2);
  });

  it('accepts a ticket drawn for the order, with one read of each fact, started together', async () => {
    const s = setup();
    await expect(verify(s, makeTicket())).resolves.toBeUndefined();
    expect([...s.chain.reads].sort()).toEqual(['beacon:200', 'epochLength', `member:${MEMBER_KEY}`, `snapshot:${SNAPSHOT}`, `vrfKey:${BUILDER}`]);
    // All five reads are in flight before the first one answers.
    const slow = setup();
    slow.chain.latencyMs = 20;
    const pending = verify(slow, makeTicket());
    expect(slow.chain.reads).toHaveLength(5);
    await pending;
  });

  it('refuses a ticket when the order facts the draw is checked against are missing', async () => {
    const s = setup();
    const ticket = makeTicket();
    const missing = { code: 'DATA_OUTPUT_DISPATCH_DRAW_UNVERIFIABLE' };
    for (const field of ['earliestSubmitHeight', 'orderSequence', 'modelId', 'profileVersion'] as const) {
      const p = { ...s.params(ticket) } as { -readonly [K in keyof VerifyDispatchDrawParams]: VerifyDispatchDrawParams[K] };
      delete p[field];
      await expect(verifyDispatchDraw(ticket, p), field).rejects.toMatchObject(missing);
    }
    expect(s.chain.reads).toEqual([]);
  });

  it('takes the epoch from the order height, never from the ticket', async () => {
    const s = setup();
    const mismatch = { code: 'DATA_OUTPUT_DISPATCH_VRF_EPOCH_MISMATCH' };
    // A ticket that is internally consistent for epoch 1 (proof, reference height, beacon,
    // snapshot) does not serve an order of epoch 2.
    const epoch1: DrawOrder = { ...ORDER, earliestSubmitHeight: 150n };
    s.chain.beacons.set(100n, proposerBeacon(100n, EPOCH_SEED));
    await expect(verify(s, makeTicket({}, epoch1))).rejects.toMatchObject(mismatch);
    // The same ticket verifies for the order it was drawn for (the snapshot is of that epoch).
    const other = setup(epoch1);
    await expect(verify(other, makeTicket({}, epoch1))).resolves.toBeUndefined();
    // Right epoch, wrong reference height: any height of the epoch but its first.
    s.chain.beacons.set(201n, proposerBeacon(201n, EPOCH_SEED));
    await expect(verify(s, makeTicket({ referenceHeight: 201n }))).rejects.toMatchObject({ ...mismatch, message: expect.stringMatching(/references height 201/) });
    await expect(verify(s, makeTicket({ vrfEpoch: 3n }))).rejects.toMatchObject(mismatch);
    // A changed epoch length moves the epoch of the same order height.
    s.chain.epochLength = 50n;
    await expect(verify(s, makeTicket())).rejects.toMatchObject(mismatch);
  });

  it('refuses epoch zero and a ticket that names no reference height', async () => {
    const early: DrawOrder = { ...ORDER, earliestSubmitHeight: 99n };
    const s = setup(early);
    const refused = { code: 'DATA_OUTPUT_DISPATCH_VRF_SEED_UNAVAILABLE' };
    await expect(verify(s, makeTicket({}, early))).rejects.toMatchObject(refused);
    // Even with a beacon offered for the height the ticket names.
    s.chain.beacons.set(50n, proposerBeacon(50n, EPOCH_SEED));
    await expect(verify(s, makeTicket({ referenceHeight: 50n, vrfEpoch: 0n }, early))).rejects.toMatchObject(refused);
  });

  it('requires the verified proposer-VRF beacon of the epoch start as the seed', async () => {
    const refused = { code: 'DATA_OUTPUT_DISPATCH_VRF_SEED_UNAVAILABLE' };
    const cases: [string, (c: DrawChain) => void][] = [
      ['placeholder beacon', (c) => c.beacons.set(200n, { ...proposerBeacon(200n, EPOCH_SEED), sourceTag: 'placeholder_blockhash_v1', verified: false })],
      ['unverified beacon', (c) => c.beacons.set(200n, { ...proposerBeacon(200n, EPOCH_SEED), verified: false })],
      ['placeholder marked verified', (c) => c.beacons.set(200n, { ...proposerBeacon(200n, EPOCH_SEED), sourceTag: 'placeholder_blockhash_v1' })],
      ['a beacon of another height', (c) => c.beacons.set(200n, proposerBeacon(199n, EPOCH_SEED))],
      ['no beacon at that height', (c) => c.beacons.delete(200n)],
      ['a beacon without randomness', (c) => c.beacons.set(200n, { ...proposerBeacon(200n, EPOCH_SEED), randomnessHex: '' })],
    ];
    for (const [name, change] of cases) {
      const s = setup();
      change(s.chain);
      await expect(verify(s, makeTicket()), name).rejects.toMatchObject(refused);
    }
    // Another beacon value is another seed: the proof no longer verifies.
    const s = setup();
    s.chain.beacons.set(200n, proposerBeacon(200n, h32(0x5f)));
    await expect(verify(s, makeTicket())).rejects.toMatchObject({ code: 'DATA_OUTPUT_DISPATCH_VRF_INVALID' });
  });

  it('binds the proof to the order: chain, session, sequence, scheme, proof and output', async () => {
    const invalid = { code: 'DATA_OUTPUT_DISPATCH_VRF_INVALID' };
    const s = setup();
    const good = makeTicket();
    await expect(verify(s, good, { chainId: 'other-chain' })).rejects.toMatchObject(invalid);
    await expect(verify(s, good, { sessionId: hash32Text(h32(0xb8)) })).rejects.toMatchObject(invalid);
    // The sequence is the order's own: a ticket for another sequence is refused even when its
    // proof is valid for the sequence it names.
    const seq6 = makeTicket({}, { ...ORDER, orderSequence: 6n });
    await expect(verify(s, seq6)).rejects.toMatchObject({ ...invalid, message: expect.stringMatching(/order_sequence 6/) });
    await expect(verify(s, makeTicket({ orderSequence: 5n, vrfProof: seq6.vrfProof, vrfOutput: seq6.vrfOutput }))).rejects.toMatchObject(invalid);
    await expect(verify(s, makeTicket({ randomnessScheme: 0 }))).rejects.toMatchObject({ ...invalid, message: expect.stringMatching(/scheme/) });
    const flipped = Uint8Array.from(good.vrfProof);
    flipped[20]! ^= 1;
    await expect(verify(s, makeTicket({ vrfProof: flipped }))).rejects.toMatchObject(invalid);
    await expect(verify(s, makeTicket({ vrfOutput: h32(8) }))).rejects.toMatchObject(invalid);
    await expect(verify(s, makeTicket({ vrfProof: new Uint8Array([1, 2]) }))).rejects.toMatchObject(invalid);
    await expect(verify(s, makeTicket({ vrfOutput: new Uint8Array(64) }))).rejects.toMatchObject(invalid);
    // A proof by another key than the Builder's registered one.
    const stranger = makeTicket(drawTicketFields(ORDER, EPOCH_SEED, h32(0x77)));
    await expect(verify(s, stranger)).rejects.toMatchObject(invalid);
  });

  it('uses the active VRF key only from its epoch on, and never a pending key', async () => {
    const unavailable = { code: 'DATA_OUTPUT_DISPATCH_VRF_KEY_UNAVAILABLE' };
    const key = ecvrfPublicKey(DRAW_VRF_SEED);
    const s = setup();
    const ticket = makeTicket();
    s.chain.vrfKeys.delete(BUILDER);
    await expect(verify(s, ticket)).rejects.toMatchObject({ ...unavailable, message: expect.stringMatching(/none is registered/) });
    // Active only from a later epoch (the order's epoch is 2).
    s.chain.vrfKeys.set(BUILDER, { activeVrfPubKey: key, activeFromEpoch: 3n, vrfAuthorizationNonce: 1n });
    await expect(verify(s, ticket)).rejects.toMatchObject({ ...unavailable, message: expect.stringMatching(/from 3/) });
    s.chain.vrfKeys.set(BUILDER, { activeVrfPubKey: new Uint8Array(), activeFromEpoch: 0n, vrfAuthorizationNonce: 1n });
    await expect(verify(s, ticket)).rejects.toMatchObject({ ...unavailable, message: expect.stringMatching(/no active key/) });
    // The key that proved the ticket is only pending (from a later epoch); the active one is another.
    const other = ecvrfPublicKey(h32(0x77));
    s.chain.vrfKeys.set(BUILDER, { activeVrfPubKey: other, activeFromEpoch: 1n, pendingVrfPubKey: key, pendingFromEpoch: 3n, vrfAuthorizationNonce: 2n });
    await expect(verify(s, ticket)).rejects.toMatchObject({ code: 'DATA_OUTPUT_DISPATCH_VRF_INVALID' });
    // Pending from an epoch that is already the order's: the chain would have activated it, so
    // the answer is stale; it is read once more and the pending key is still not used.
    s.chain.reads.length = 0;
    s.chain.vrfKeys.set(BUILDER, { activeVrfPubKey: other, activeFromEpoch: 1n, pendingVrfPubKey: key, pendingFromEpoch: 2n, vrfAuthorizationNonce: 2n });
    await expect(verify(s, ticket)).rejects.toMatchObject({ ...unavailable, message: expect.stringMatching(/pending from epoch 2/) });
    expect(s.chain.reads.filter((r) => r.startsWith('vrfKey:'))).toHaveLength(2);
    // An earlier active key keeps serving until the pending one's epoch.
    s.chain.vrfKeys.set(BUILDER, { activeVrfPubKey: key, activeFromEpoch: 1n, pendingVrfPubKey: other, pendingFromEpoch: 3n, vrfAuthorizationNonce: 2n });
    await expect(verify(s, ticket)).resolves.toBeUndefined();
  });

  it('re-reads a cached VRF key once when its pending key should already be active', async () => {
    const key = ecvrfPublicKey(DRAW_VRF_SEED);
    const old = ecvrfPublicKey(h32(0x77));
    const s = setup();
    const cache = new DispatchDrawCache();
    // Cached while the new key was pending from epoch 2.
    s.chain.vrfKeys.set(BUILDER, { activeVrfPubKey: old, activeFromEpoch: 1n, pendingVrfPubKey: key, pendingFromEpoch: 2n, vrfAuthorizationNonce: 2n });
    await cache.reader(s.chain.reader).getBuilderVrfKey(BUILDER);
    // The chain has activated it since.
    s.chain.vrfKeys.set(BUILDER, { activeVrfPubKey: key, activeFromEpoch: 2n, vrfAuthorizationNonce: 2n });
    await expect(verify(s, makeTicket(), { cache })).resolves.toBeUndefined();
    expect(s.chain.reads.filter((r) => r.startsWith('vrfKey:'))).toHaveLength(2);
    // The fresh answer replaced the stale one.
    await expect(cache.reader(s.chain.reader).getBuilderVrfKey(BUILDER)).resolves.toMatchObject({ activeFromEpoch: 2n });
    expect(s.chain.reads.filter((r) => r.startsWith('vrfKey:'))).toHaveLength(2);
  });

  it('requires the target to be in the ticket snapshot, with its slot and a weight, in the order epoch', async () => {
    const refused = { code: 'DATA_OUTPUT_DISPATCH_TARGET_NOT_IN_POOL' };
    const member = { inPool: true, slot: TARGET.slot, slotVersion: TARGET.slotVersion, candidateWeight: 7n, weightInputsPresent: true };
    const cases: [string, (c: DrawChain) => void, RegExp][] = [
      ['not in the pool', (c) => c.members.delete(MEMBER_KEY), /is not in snapshot/],
      ['in_pool false', (c) => c.members.set(MEMBER_KEY, { ...member, inPool: false }), /is not in snapshot/],
      ['zero weight', (c) => c.members.set(MEMBER_KEY, { ...member, candidateWeight: 0n }), /no weight/],
      ['in the pool without weight inputs', (c) => c.members.set(MEMBER_KEY, { ...member, weightInputsPresent: false }), /no weight inputs/],
      ['another slot', (c) => c.members.set(MEMBER_KEY, { ...member, slot: TARGET.slot + 1 }), /holds slot 5/],
      ['another slot version', (c) => c.members.set(MEMBER_KEY, { ...member, slotVersion: TARGET.slotVersion + 1n }), /version 3/],
      ['a snapshot of an earlier epoch', (c) => c.snapshots.set(SNAPSHOT, { snapshotId: SNAPSHOT, epoch: 1n, status: '' }), /is of epoch 1/],
      ['a snapshot of a later epoch', (c) => c.snapshots.set(SNAPSHOT, { snapshotId: SNAPSHOT, epoch: 3n, status: '' }), /is of epoch 3/],
      ['a header for another snapshot', (c) => c.snapshots.set(SNAPSHOT, { snapshotId: hash32Text(h32(8)), epoch: 2n, status: '' }), /returned/],
      ['an unknown snapshot', (c) => c.snapshots.delete(SNAPSHOT), /no candidate pool snapshot/],
      ['a snapshot built but not yet active', (c) => c.snapshots.set(SNAPSHOT, { snapshotId: SNAPSHOT, epoch: 2n, status: 'CANDIDATE_POOL_SNAPSHOT_STATUS_READY' }), /is not a published snapshot/],
      ['a snapshot without a status', (c) => c.snapshots.set(SNAPSHOT, { snapshotId: SNAPSHOT, epoch: 2n, status: '' }), /is not a published snapshot/],
    ];
    for (const [name, change, message] of cases) {
      const s = setup();
      change(s.chain);
      await expect(verify(s, makeTicket()), name).rejects.toMatchObject({ ...refused, message: expect.stringMatching(message) });
    }
    const s = setup();
    // The weight is the one frozen for the order's model profile.
    await expect(verify(s, makeTicket(), { profileVersion: 2n })).rejects.toMatchObject({ ...refused, message: expect.stringMatching(/is not in snapshot/) });
    expect(s.chain.reads).toContain(`member:${SNAPSHOT}/${WORKER}/${DRAW_MODEL_ID}/2`);
    await expect(verify(s, makeTicket(), { modelId: `0x${'c'.repeat(64)}` })).rejects.toMatchObject(refused);
    // The target's own snapshot reference must be the ticket's.
    const elsewhere = makeTicket({ target: { $typeName: 'task.v1.CandidateMemberRefV1', candidatePoolSnapshotId: h32(8), slot: TARGET.slot, slotVersion: TARGET.slotVersion, operatorAddress: WORKER } });
    await expect(verify(s, elsewhere)).rejects.toMatchObject(refused);
    const noTarget = makeTicket();
    delete noTarget.target;
    await expect(verify(s, noTarget)).rejects.toMatchObject(refused);
  });

  it('throws a failed read as is', async () => {
    const s = setup();
    const boom = new Error('connection reset');
    s.chain.reader.getCandidatePoolSnapshot = async () => { throw boom; };
    await expect(verify(s, makeTicket())).rejects.toBe(boom);
  });
});

describe('DispatchDrawCache', () => {
  it('reuses the reads across tickets and does not verify a verified ticket again', async () => {
    const s = setup();
    const cache = new DispatchDrawCache();
    const ticket = makeTicket();
    await verify(s, ticket, { cache });
    expect(s.chain.reads).toHaveLength(5);
    // The same ticket again (a re-sent header): nothing is read.
    await verify(s, ticket, { cache });
    expect(s.chain.reads).toHaveLength(5);
    // Another order of the session in the same epoch, same target: nothing is read either.
    const next: DrawOrder = { ...ORDER, orderSequence: 6n, earliestSubmitHeight: 260n };
    const nextTicket = makeTicket({}, next);
    await verifyDispatchDraw(nextTicket, { ...s.params(nextTicket), orderSequence: 6n, earliestSubmitHeight: 260n, cache });
    expect(s.chain.reads).toHaveLength(5);
    // A verified ticket is remembered for the order it was verified against only.
    await expect(verify(s, ticket, { cache, earliestSubmitHeight: 150n })).rejects.toMatchObject({ code: 'DATA_OUTPUT_DISPATCH_VRF_EPOCH_MISMATCH' });
    // Concurrent verifications of one ticket share one run.
    const fresh = setup();
    const shared = new DispatchDrawCache();
    await Promise.all([verify(fresh, ticket, { cache: shared }), verify(fresh, ticket, { cache: shared })]);
    expect(fresh.chain.reads).toHaveLength(5);
  });

  it('reads the epoch length and the VRF key again after their reuse time, the committed facts never', async () => {
    const s = setup();
    let now = 1_000;
    const cache = new DispatchDrawCache({ now: () => now, mutableTtlMs: 60_000 });
    const reads = cache.reader(s.chain.reader);
    const all = async (): Promise<void> => {
      await reads.getEpochLengthBlocks();
      await reads.getBuilderVrfKey(BUILDER);
      await reads.getBeacon(200n);
      await reads.getCandidatePoolSnapshot(SNAPSHOT);
      await reads.getCandidatePoolSnapshotMember(SNAPSHOT, WORKER, DRAW_MODEL_ID, DRAW_PROFILE_VERSION);
    };
    await all();
    now += 60_000;
    await all();
    expect(s.chain.reads).toHaveLength(5);
    now += 1;
    await all();
    expect(s.chain.reads.slice(5)).toEqual(['epochLength', `vrfKey:${BUILDER}`]);
    cache.invalidate();
    await all();
    expect(s.chain.reads).toHaveLength(12);
  });

  it('never caches a failure, and bounds its size', async () => {
    const s = setup();
    const cache = new DispatchDrawCache({ maxEntries: 2 });
    const reads = cache.reader(s.chain.reader);
    await expect(reads.getBeacon(300n)).rejects.toMatchObject({ code: 'CHAIN_QUERY_NOT_FOUND' });
    s.chain.beacons.set(300n, proposerBeacon(300n, EPOCH_SEED));
    await expect(reads.getBeacon(300n)).resolves.toMatchObject({ height: 300n });
    await reads.getBeacon(200n);
    await reads.getBeacon(300n);
    expect(s.chain.reads.filter((r) => r === 'beacon:300')).toHaveLength(2);
    // A third key evicts the oldest (300).
    s.chain.beacons.set(400n, proposerBeacon(400n, EPOCH_SEED));
    await reads.getBeacon(400n);
    await reads.getBeacon(300n);
    expect(s.chain.reads.filter((r) => r === 'beacon:300')).toHaveLength(3);
    // A ticket that failed is verified again.
    const failing = makeTicket({ vrfOutput: h32(8) });
    await expect(verify(s, failing, { cache })).rejects.toMatchObject({ code: 'DATA_OUTPUT_DISPATCH_VRF_INVALID' });
    await expect(verify(s, failing, { cache })).rejects.toMatchObject({ code: 'DATA_OUTPUT_DISPATCH_VRF_INVALID' });
  });
});

describe('HubReader draw reads', () => {
  const key = ecvrfPublicKey(DRAW_VRF_SEED);
  const routes: Record<string, unknown> = {};
  const urls: string[] = [];
  const fetch: FetchLike = async (url) => {
    urls.push(url);
    const body = routes[url.replace('http://node', '')];
    return { ok: body !== undefined, status: body === undefined ? 404 : 200, json: async () => body };
  };
  const hub = new HubReader({ baseUrl: 'http://node/', fetch, retry: { attempts: 1 } });

  it('reads the epoch length from the hub params', async () => {
    routes['/TrueOpen/hub/v1/params'] = { params: { phase0: {}, epoch: { epoch_length_blocks: '100', delta_w_blocks: '10' } } };
    await expect(hub.getEpochLengthBlocks()).resolves.toBe(DRAW_EPOCH_LENGTH);
    routes['/TrueOpen/hub/v1/params'] = { params: { epoch: { epoch_length_blocks: '0' } } };
    await expect(hub.getEpochLengthBlocks()).rejects.toMatchObject({ code: 'CHAIN_QUERY_MALFORMED' });
    routes['/TrueOpen/hub/v1/params'] = { params: { epoch: {} } };
    await expect(hub.getEpochLengthBlocks()).rejects.toMatchObject({ code: 'CHAIN_QUERY_MALFORMED' });
  });

  it('parses the four reads as a node returns them', async () => {
    // Response bodies shaped as a running node's REST gateway returned them (addresses, hashes and keys
    // replaced): zero-valued fields are omitted, the VRF key row has no wrapper object.
    const builder = BUILDER;
    const worker = WORKER;
    const snapshot = '0x0101010101010101010101010101010101010101010101010101010101010101';
    const model = '0x0202020202020202020202020202020202020202020202020202020202020202';
    routes[`/TrueOpen/hub/v1/vrf_key/${builder}?participant_type=2`] =
      { active_from_epoch: '19', active_vrf_pubkey: bytesToBase64(key), vrf_authorization_nonce: '1' };
    const vrfKey = await hub.getBuilderVrfKey(builder);
    expect(vrfKey.activeFromEpoch).toBe(19n);
    expect(vrfKey.activeVrfPubKey).toHaveLength(32);
    expect(vrfKey.pendingVrfPubKey).toBeUndefined();

    routes[`/TrueOpen/hub/v1/candidate_pool/snapshot/${snapshot}`] = { snapshot: {
      active_bitmap_hash: '0x0303030303030303030303030303030303030303030303030303030303030303', active_count: 9, effective_height: '1830000',
      epoch: '3050', expires_height: '1830600', member_set_hash: '0x0404040404040404040404040404040404040404040404040404040404040404',
      pool_hash: '0x0505050505050505050505050505050505050505050505050505050505050505', published_height: '1830000', slot_capacity: 4096,
      snapshot_id: snapshot, status: 'CANDIDATE_POOL_SNAPSHOT_STATUS_ACTIVE', worker_performance_weight_ppm: 700000, worker_stake_weight_ppm: 300000,
    } };
    await expect(hub.getCandidatePoolSnapshot(snapshot)).resolves.toEqual({ snapshotId: snapshot, epoch: 3050n, status: 'CANDIDATE_POOL_SNAPSHOT_STATUS_ACTIVE' });

    const memberRoute = (operator: string): string =>
      `/TrueOpen/trueopenhub/v1/candidate_pool/${snapshot}/member_by_operator/${operator}?model_id=${model}&profile_version=1`;
    // The devnet shape (2026-12-05): weight_inputs is present for an in-pool member.
    routes[memberRoute(worker)] = { member: {
      binding_hash: '0x0606060606060606060606060606060606060606060606060606060606060606', candidate_weight: '1000000', in_pool: true,
      min_stake_snapshot: { atomic_units: '1000000' }, profile_support_fresh: true, slot: 0, slot_version: '1',
      weight_inputs: {
        active_bond: { atomic_units: '1000000000' }, available_bond: { atomic_units: '1000000000' }, candidate_jail_factor_ppm: 1000000,
        inference_capable: true, performance_method_version: 1, performance_score_ppm: 1000000, staked: true, tombstoned: false, unbonding: false,
        profiles: [{ model_id: model, profile_version: 1, inference_capable: true, profile_support_fresh: true, min_stake_snapshot: { atomic_units: '1000000' } }],
      },
    } };
    const member = await hub.getCandidatePoolSnapshotMember(snapshot, worker, model, 1n);
    expect(member).toMatchObject({ inPool: true, candidateWeight: 1000000n, slot: 0, slotVersion: 1n, weightInputsPresent: true });
    // An operator outside the snapshot: no weight field at all.
    routes[memberRoute(builder)] = { member: { in_pool: false, slot: 0, slot_version: '0' } };
    const outsider = await hub.getCandidatePoolSnapshotMember(snapshot, builder, model, 1n);
    expect(outsider).toMatchObject({ inPool: false, candidateWeight: 0n });

    routes['/TrueOpen/hub/v1/beacon/1830000'] = { beacon: {
      block_hash: '0x0707070707070707070707070707070707070707070707070707070707070707', height: '1830000',
      proof_digest: '0x0808080808080808080808080808080808080808080808080808080808080808',
      proposer_consensus_address: 'trueopenvalcons1exampleexampleexampleexampleexamplexxx',
      randomness_hex: 'abababababababababababababababababababababababababababababababab', source_tag: 'proposer_vrf_v1', verified: true,
    } };
    const beacon = await hub.getBeacon(1830000n);
    expect(beacon).toMatchObject({ sourceTag: 'proposer_vrf_v1', verified: true });
  });

  it('reads a Builder VRF key with the Builder participant type', async () => {
    const route = `/TrueOpen/hub/v1/vrf_key/${BUILDER}?participant_type=2`;
    routes[route] = { active_vrf_pubkey: bytesToBase64(key), active_from_epoch: '2', vrf_authorization_nonce: '1' };
    await expect(hub.getBuilderVrfKey(BUILDER)).resolves.toEqual({ activeVrfPubKey: key, activeFromEpoch: 2n, vrfAuthorizationNonce: 1n });
    expect(urls.at(-1)).toBe(`http://node${route}`);
    const pending = ecvrfPublicKey(h32(0x77));
    routes[route] = { active_vrf_pubkey: bytesToBase64(key), active_from_epoch: '2', pending_vrf_pubkey: bytesToBase64(pending), pending_from_epoch: '9', vrf_authorization_nonce: '2' };
    await expect(hub.getBuilderVrfKey(BUILDER)).resolves.toEqual({ activeVrfPubKey: key, activeFromEpoch: 2n, pendingVrfPubKey: pending, pendingFromEpoch: 9n, vrfAuthorizationNonce: 2n });
    // A first key that is still pending: no active key yet.
    routes[route] = { active_vrf_pubkey: '', pending_vrf_pubkey: bytesToBase64(pending), pending_from_epoch: '9' };
    await expect(hub.getBuilderVrfKey(BUILDER)).resolves.toMatchObject({ activeVrfPubKey: new Uint8Array(), activeFromEpoch: 0n, pendingFromEpoch: 9n });
    routes[route] = { active_vrf_pubkey: bytesToBase64(key.subarray(1)), active_from_epoch: '2' };
    await expect(hub.getBuilderVrfKey(BUILDER)).rejects.toMatchObject({ code: 'CHAIN_QUERY_MALFORMED' });
    routes[route] = { active_vrf_pubkey: bytesToBase64(key), active_from_epoch: '2', pending_vrf_pubkey: bytesToBase64(pending) };
    await expect(hub.getBuilderVrfKey(BUILDER)).rejects.toMatchObject({ code: 'CHAIN_QUERY_MALFORMED' });
    delete routes[route];
    await expect(hub.getBuilderVrfKey(BUILDER)).rejects.toMatchObject({ code: 'CHAIN_QUERY_NOT_FOUND' });
  });

  it('reads a snapshot header and a membership by operator', async () => {
    routes[`/TrueOpen/hub/v1/candidate_pool/snapshot/${SNAPSHOT}`] = { snapshot: { epoch: '2', snapshot_id: SNAPSHOT, status: 'CANDIDATE_POOL_SNAPSHOT_STATUS_ACTIVE', slot_capacity: 8 } };
    await expect(hub.getCandidatePoolSnapshot(SNAPSHOT)).resolves.toEqual({ snapshotId: SNAPSHOT, epoch: 2n, status: 'CANDIDATE_POOL_SNAPSHOT_STATUS_ACTIVE' });
    // This route is under trueopenhub, and names the order's model profile.
    const route = `/TrueOpen/trueopenhub/v1/candidate_pool/${SNAPSHOT}/member_by_operator/${WORKER}?model_id=${DRAW_MODEL_ID}&profile_version=1`;
    routes[route] = { member: { in_pool: true, slot: 4, slot_version: '2', binding_hash: SNAPSHOT, profile_support_fresh: true, candidate_weight: '7', weight_inputs: { inference_capable: true } } };
    await expect(hub.getCandidatePoolSnapshotMember(SNAPSHOT, WORKER, DRAW_MODEL_ID, 1n)).resolves.toEqual({ inPool: true, slot: 4, slotVersion: 2n, candidateWeight: 7n, weightInputsPresent: true });
    expect(urls.at(-1)).toBe(`http://node${route}`);
    // An operator outside the snapshot comes back as an empty member.
    routes[route] = { member: {} };
    await expect(hub.getCandidatePoolSnapshotMember(SNAPSHOT, WORKER, DRAW_MODEL_ID, 1n)).resolves.toEqual({ inPool: false, slot: 0, slotVersion: 0n, candidateWeight: 0n, weightInputsPresent: false });
    // An in-pool member whose view has no weight_inputs is reported as such.
    routes[route] = { member: { in_pool: true, slot: 4, slot_version: '2', candidate_weight: '7' } };
    await expect(hub.getCandidatePoolSnapshotMember(SNAPSHOT, WORKER, DRAW_MODEL_ID, 1n)).resolves.toMatchObject({ inPool: true, weightInputsPresent: false });
    routes[route] = { member: { in_pool: false, slot: 0, slot_version: '0' } };
    await expect(hub.getCandidatePoolSnapshotMember(SNAPSHOT, WORKER, DRAW_MODEL_ID, 1n)).resolves.toMatchObject({ inPool: false, candidateWeight: 0n });
    await expect(hub.getCandidatePoolSnapshotMember('09'.repeat(32), WORKER, DRAW_MODEL_ID, 1n)).rejects.toMatchObject({ code: 'SDK_LOCAL_HASH32_INVALID' });
  });
});
