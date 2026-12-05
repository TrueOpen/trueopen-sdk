import type { DispatchTicketV1 } from '../gen/task/v1/dispatch_pb.js';
import { DispatchRandomnessSchemeV1 } from '../gen/task/v1/dispatch_pb.js';
import { ECVRF_OUTPUT_BYTES, ECVRF_PROOF_BYTES, ECVRF_PUBLIC_KEY_BYTES, ecvrfVerify } from '../codec/ecvrf';
import { canonicalFrameBytes, uint64BE } from '../codec/domain-hash';
import { sha256 } from '../codec/hash';
import { hash32Text, strictHash32 } from '../codec/hash32';
import { TrueOpenError, dataError } from '../errors/errors';
import { BEACON_SOURCE_PROPOSER_VRF_V1 } from '../types/hub';
import type { BeaconView, BuilderVrfKey, CandidatePoolSnapshotHeader, CandidatePoolSnapshotMember } from '../types/hub';
import { bytesEqual, concatBytes, fromHex, toHex } from '../util/bytes';

/**
 * Verification of the VRF draw behind a DispatchTicketV1.
 *
 * A Builder picks the Worker of an order with a VRF over an input everyone can recompute:
 *
 *   epoch      = order.earliest_submit_height / epoch_length_blocks   (integer division)
 *   epoch_seed = randomness of the chain beacon at height epoch * epoch_length_blocks
 *   alpha      = SHA-256(FRAME_V1("TRUEOPEN_DISPATCH_VRF_INPUT_V1", chain_id, u64be(epoch),
 *                epoch_seed, session_id, u64be(order_sequence)))
 *   beta       = ECVRF-EDWARDS25519-SHA512-ELL2 output of the ticket's proof under the Builder's
 *                VRF key for that epoch
 *   vrf_output = SHA-256("TRUEOPEN_DISPATCH_RANDOMNESS_V1" || 0x00 || beta)
 *
 * The epoch, the session and the sequence come from the order the user signed, never from the
 * ticket. Epoch zero has no seed. The beacon must be a committed, verified proposer-VRF beacon:
 * a placeholder beacon is not a seed.
 */

/** Signing domain of DispatchVrfInputV1 (wire's domain registry). */
export const DOMAIN_DISPATCH_VRF_INPUT_V1 = 'TRUEOPEN_DISPATCH_VRF_INPUT_V1';
/** Context of the reduction from the 64-byte VRF output to the ticket's 32-byte vrf_output. */
export const DISPATCH_RANDOMNESS_REDUCTION_DOMAIN = 'TRUEOPEN_DISPATCH_RANDOMNESS_V1';

const enc = new TextEncoder();

export interface DispatchVrfInput {
  readonly chainId: string;
  readonly epoch: bigint;
  /** Raw 32 bytes. */
  readonly epochSeed: Uint8Array;
  /** Raw 32 bytes. */
  readonly sessionId: Uint8Array;
  readonly orderSequence: bigint;
}

/** The canonical signing preimage of DispatchVrfInputV1: its fields in schema order, framed after the domain. */
export function dispatchVrfInputPreimage(input: DispatchVrfInput): Uint8Array {
  if (input.epochSeed.length !== 32 || input.sessionId.length !== 32) {
    throw dataError('DATA_OUTPUT_DISPATCH_VRF_INVALID', 'dispatch VRF input needs a 32-byte epoch_seed and session_id');
  }
  return canonicalFrameBytes(
    enc.encode(DOMAIN_DISPATCH_VRF_INPUT_V1),
    enc.encode(input.chainId),
    uint64BE(input.epoch),
    input.epochSeed,
    input.sessionId,
    uint64BE(input.orderSequence),
  );
}

/** alpha: SHA-256 of dispatchVrfInputPreimage, the 32-byte input the Builder's VRF key proves. */
export function dispatchVrfAlpha(input: DispatchVrfInput): Uint8Array {
  return sha256(dispatchVrfInputPreimage(input));
}

/** The ticket's vrf_output for a 64-byte VRF output: SHA-256(reduction domain || 0x00 || beta). */
export function reduceDispatchRandomness(beta: Uint8Array): Uint8Array {
  if (beta.length !== ECVRF_OUTPUT_BYTES) throw dataError('DATA_OUTPUT_DISPATCH_VRF_INVALID', 'ECVRF beta must be 64 bytes');
  return sha256(concatBytes(enc.encode(DISPATCH_RANDOMNESS_REDUCTION_DOMAIN), Uint8Array.of(0), beta));
}

/**
 * Whether `proof` is a valid VRF proof of the 32-byte `alpha` under `publicKey` and `randomness`
 * is the reduction of its output (the pair a ticket carries as vrf_proof and vrf_output).
 */
export function verifyDispatchVrf(publicKey: Uint8Array, alpha: Uint8Array, proof: Uint8Array, randomness: Uint8Array): boolean {
  if (publicKey.length !== ECVRF_PUBLIC_KEY_BYTES || alpha.length !== 32 || proof.length !== ECVRF_PROOF_BYTES || randomness.length !== 32) return false;
  const beta = ecvrfVerify(publicKey, alpha, proof);
  return beta !== undefined && bytesEqual(reduceDispatchRandomness(beta), randomness);
}

export interface DispatchEpochSeed {
  readonly epoch: bigint;
  /** epoch * epoch_length_blocks: the height whose beacon seeds the epoch. */
  readonly referenceHeight: bigint;
  /** Raw 32 bytes. */
  readonly seed: Uint8Array;
}

const seedUnavailable = (why: string): TrueOpenError => dataError('DATA_OUTPUT_DISPATCH_VRF_SEED_UNAVAILABLE', `dispatch epoch seed: ${why}`);

const MAX_HEIGHT = (1n << 63n) - 1n;

/** The dispatch epoch of an order height and the height whose beacon seeds it. Epoch zero has no seed. */
export function dispatchEpochOf(orderHeight: bigint, epochLengthBlocks: bigint): { readonly epoch: bigint; readonly referenceHeight: bigint } {
  if (orderHeight <= 0n || orderHeight > MAX_HEIGHT || epochLengthBlocks <= 0n) {
    throw seedUnavailable('invalid order height or epoch length');
  }
  const epoch = orderHeight / epochLengthBlocks;
  if (epoch === 0n) throw seedUnavailable('epoch zero has no beacon to seed it');
  return { epoch, referenceHeight: epoch * epochLengthBlocks };
}

/**
 * The epoch seed of an order: the randomness of the beacon at exactly the epoch's first height,
 * which must be a verified proposer-VRF beacon. Throws DATA_OUTPUT_DISPATCH_VRF_SEED_UNAVAILABLE.
 */
export function resolveDispatchEpochSeed(orderHeight: bigint, epochLengthBlocks: bigint, beacon: BeaconView): DispatchEpochSeed {
  const { epoch, referenceHeight } = dispatchEpochOf(orderHeight, epochLengthBlocks);
  if (beacon.height !== referenceHeight) {
    throw seedUnavailable(`the beacon is of height ${beacon.height}, not the epoch start ${referenceHeight}`);
  }
  if (beacon.sourceTag !== BEACON_SOURCE_PROPOSER_VRF_V1 || beacon.verified !== true) {
    throw seedUnavailable(`the beacon at ${referenceHeight} is not a verified proposer-VRF beacon (source ${beacon.sourceTag || 'unset'})`);
  }
  if (!/^[0-9a-f]{64}$/.test(beacon.randomnessHex)) throw seedUnavailable(`the beacon at ${referenceHeight} has no 32-byte randomness`);
  return { epoch, referenceHeight, seed: fromHex(beacon.randomnessHex) };
}

/** The chain reads the draw check needs (HubReader provides them). */
export interface DispatchDrawReader {
  /** Hub params epoch.epoch_length_blocks. */
  getEpochLengthBlocks(): Promise<bigint>;
  getBeacon(height: bigint): Promise<BeaconView>;
  getBuilderVrfKey(builderAddress: string): Promise<BuilderVrfKey>;
  getCandidatePoolSnapshot(snapshotId: string): Promise<CandidatePoolSnapshotHeader>;
  getCandidatePoolSnapshotMember(snapshotId: string, operatorAddress: string, modelId: string, profileVersion: bigint): Promise<CandidatePoolSnapshotMember>;
}

/** How long the reads that governance or a key rotation can change (epoch length, VRF key) are reused. */
export const DISPATCH_DRAW_MUTABLE_READ_TTL_MS = 60_000;
/** Entries kept per cache before the oldest are dropped. */
export const DISPATCH_DRAW_CACHE_MAX_ENTRIES = 512;

export interface DispatchDrawCacheOptions {
  /** Clock, for tests; defaults to Date.now. */
  readonly now?: () => number;
  /** Reuse time of the epoch length and the VRF keys; default DISPATCH_DRAW_MUTABLE_READ_TTL_MS. */
  readonly mutableTtlMs?: number;
  readonly maxEntries?: number;
}

interface CachedRead {
  readonly read: Promise<unknown>;
  readonly at: number;
}

/**
 * Reuses the draw check's chain reads, and its result per ticket, across the streams of one
 * client:
 *
 * - facts that never change once committed are kept until evicted: the beacon of a height, a
 *   snapshot's header (by snapshot id) and a membership (by snapshot, operator, model and
 *   profile version);
 * - the epoch length and each Builder's VRF key are reused for `mutableTtlMs`;
 * - a ticket whose draw verified is not verified again (the Builder re-sends its header on every
 *   record status change and resubscription).
 *
 * Concurrent reads of one key share one request. Failures are never cached.
 */
export class DispatchDrawCache {
  private readonly now: () => number;
  private readonly ttlMs: number;
  private readonly maxEntries: number;
  private readonly reads = new Map<string, CachedRead>();
  private readonly verified = new Map<string, Promise<void>>();

  constructor(opts: DispatchDrawCacheOptions = {}) {
    this.now = opts.now ?? (() => Date.now());
    this.ttlMs = opts.mutableTtlMs ?? DISPATCH_DRAW_MUTABLE_READ_TTL_MS;
    this.maxEntries = opts.maxEntries ?? DISPATCH_DRAW_CACHE_MAX_ENTRIES;
  }

  /** Drops every cached read and result. */
  invalidate(): void {
    this.reads.clear();
    this.verified.clear();
  }

  /** Drops the cached VRF key of one Builder, so the next read asks the chain. */
  forgetBuilderVrfKey(builderAddress: string): void {
    this.reads.delete(`vrfKey:${builderAddress}`);
  }

  /** `reader`'s reads, served from this cache. */
  reader(reader: DispatchDrawReader): DispatchDrawReader {
    return {
      getEpochLengthBlocks: () => this.memo('epochLength', true, () => reader.getEpochLengthBlocks()),
      getBeacon: (height) => this.memo(`beacon:${height}`, false, () => reader.getBeacon(height)),
      getBuilderVrfKey: (builder) => this.memo(`vrfKey:${builder}`, true, () => reader.getBuilderVrfKey(builder)),
      // A snapshot's header is final only once it is ACTIVE or EXPIRED: the next epoch's snapshot
      // can be read as READY before it takes effect, and that answer must not outlive the read.
      getCandidatePoolSnapshot: (id) =>
        this.memo(`snapshot:${id}`, false, () => reader.getCandidatePoolSnapshot(id), (header) => isPublishedSnapshotStatus(header.status)),
      getCandidatePoolSnapshotMember: (id, operator, modelId, profileVersion) =>
        this.memo(`member:${id}:${operator}:${modelId}:${profileVersion}`, false, () => reader.getCandidatePoolSnapshotMember(id, operator, modelId, profileVersion)),
    };
  }

  /** Runs `verify` unless `key` already verified; concurrent calls share one run. */
  once(key: string, verify: () => Promise<void>): Promise<void> {
    const hit = this.verified.get(key);
    if (hit !== undefined) return hit;
    const run = verify();
    this.verified.set(key, run);
    trim(this.verified, this.maxEntries);
    run.catch(() => { if (this.verified.get(key) === run) this.verified.delete(key); });
    return run;
  }

  /** `keep`: whether an answer may stay cached; one that may not is served to the calls in flight only. */
  private memo<T>(key: string, expires: boolean, read: () => Promise<T>, keep?: (value: T) => boolean): Promise<T> {
    const hit = this.reads.get(key);
    if (hit !== undefined && (!expires || this.now() - hit.at <= this.ttlMs)) return hit.read as Promise<T>;
    const fresh = read();
    this.reads.delete(key);
    this.reads.set(key, { read: fresh, at: this.now() });
    trim(this.reads, this.maxEntries);
    const drop = (): void => { if (this.reads.get(key)?.read === fresh) this.reads.delete(key); };
    fresh.then((value) => { if (keep !== undefined && !keep(value)) drop(); }, drop);
    return fresh;
  }
}

/** A candidate pool snapshot the chain accepts in a dispatch: in effect, or past its epoch. */
function isPublishedSnapshotStatus(status: string): boolean {
  return status === 'CANDIDATE_POOL_SNAPSHOT_STATUS_ACTIVE' || status === 'CANDIDATE_POOL_SNAPSHOT_STATUS_EXPIRED';
}

function trim(map: Map<string, unknown>, max: number): void {
  for (const key of map.keys()) {
    if (map.size <= max) return;
    map.delete(key);
  }
}

export interface VerifyDispatchDrawParams {
  readonly chainId: string;
  /** Hash32 text of the session_id of the user's own order. */
  readonly sessionId: string;
  /** The winner ticket's signing digest (names the result in the cache). */
  readonly ticketHash: Uint8Array;
  /** The order's order_sequence, as the user signed it. */
  readonly orderSequence?: bigint;
  /** The order's earliest_submit_height, as the user signed it. */
  readonly earliestSubmitHeight?: bigint;
  /** Hash32 text of the order's model_id. */
  readonly modelId?: string;
  /** The order's profile_version. */
  readonly profileVersion?: bigint;
  readonly reader: DispatchDrawReader;
  readonly cache?: DispatchDrawCache;
}

const notFound = (e: unknown): boolean => e instanceof TrueOpenError && e.code === 'CHAIN_QUERY_NOT_FOUND';

/** Awaits a read started earlier; a chain "not found" becomes `missing()`, any other failure is thrown as is. */
async function settled<T>(read: Promise<T>, missing: () => TrueOpenError): Promise<T> {
  try {
    return await read;
  } catch (e) {
    throw notFound(e) ? missing() : e;
  }
}

/**
 * Verifies the VRF draw a winner ticket claims, against the user's own order and the chain:
 *
 * 1. the ticket uses the Builder-VRF scheme and names the order's own order_sequence;
 * 2. `ticket.vrf_epoch` is the order's epoch and `ticket.reference_height` is that epoch's first
 *    height (DATA_OUTPUT_DISPATCH_VRF_EPOCH_MISMATCH);
 * 3. the beacon at that height is a verified proposer-VRF beacon; its randomness is the epoch
 *    seed (DATA_OUTPUT_DISPATCH_VRF_SEED_UNAVAILABLE; epoch zero has none);
 * 4. the Builder has an active VRF key with `active_from_epoch <= epoch`. A pending key is never
 *    used; an answer whose pending key should already be active is stale and is read once more
 *    (DATA_OUTPUT_DISPATCH_VRF_KEY_UNAVAILABLE);
 * 5. `ticket.vrf_proof` verifies under that key over alpha, and `ticket.vrf_output` is the
 *    reduction of its output (DATA_OUTPUT_DISPATCH_VRF_INVALID);
 * 6. the ticket's target is in the ticket's candidate pool snapshot with the same slot and
 *    slot_version and a non-zero weight for the order's model profile, and the snapshot is of
 *    the order's epoch (DATA_OUTPUT_DISPATCH_TARGET_NOT_IN_POOL).
 *
 * Without the order's earliest_submit_height, order_sequence, model_id and profile_version the
 * draw cannot be checked and the ticket is refused (DATA_OUTPUT_DISPATCH_DRAW_UNVERIFIABLE).
 *
 * This does not verify the draw ORDER or the ROSTER: that the target is the first available
 * member of the weighted order the randomness yields. A Builder can still name any member of
 * the pool; the chain decides that when it records the dispatch.
 *
 * The reads are started together. A failed read is thrown as is, except that a chain "not
 * found" is the corresponding refusal above.
 */
export function verifyDispatchDraw(ticket: DispatchTicketV1, p: VerifyDispatchDrawParams): Promise<void> {
  const { orderSequence, earliestSubmitHeight, modelId, profileVersion } = p;
  if (orderSequence === undefined || earliestSubmitHeight === undefined || modelId === undefined || profileVersion === undefined) {
    return Promise.reject(dataError('DATA_OUTPUT_DISPATCH_DRAW_UNVERIFIABLE',
      'the dispatch draw needs the order\'s earliest_submit_height, order_sequence, model_id and profile_version'));
  }
  const order = { orderSequence, earliestSubmitHeight, modelId, profileVersion };
  const run = (): Promise<void> => verifyDraw(ticket, p, order);
  if (p.cache === undefined) return run();
  const key = [toHex(p.ticketHash), p.chainId, p.sessionId, orderSequence, earliestSubmitHeight, modelId, profileVersion].join('|');
  return p.cache.once(key, run);
}

interface OrderFacts {
  readonly orderSequence: bigint;
  readonly earliestSubmitHeight: bigint;
  readonly modelId: string;
  readonly profileVersion: bigint;
}

async function verifyDraw(ticket: DispatchTicketV1, p: VerifyDispatchDrawParams, order: OrderFacts): Promise<void> {
  const vrfInvalid = (why: string): TrueOpenError => dataError('DATA_OUTPUT_DISPATCH_VRF_INVALID', `dispatch ticket VRF: ${why}`);
  const notInPool = (why: string): TrueOpenError => dataError('DATA_OUTPUT_DISPATCH_TARGET_NOT_IN_POOL', `dispatch ticket target: ${why}`);
  const sessionId = strictHash32('session_id', p.sessionId);
  const modelId = hash32Text(strictHash32('model_id', order.modelId));
  const target = ticket.target;
  if (ticket.randomnessScheme !== DispatchRandomnessSchemeV1.BUILDER_VRF) throw vrfInvalid('the randomness scheme is not the Builder VRF');
  if (ticket.orderSequence !== order.orderSequence) throw vrfInvalid(`the ticket is of order_sequence ${ticket.orderSequence}, the order is ${order.orderSequence}`);
  if (ticket.vrfProof.length !== ECVRF_PROOF_BYTES || ticket.vrfOutput.length !== 32) throw vrfInvalid('vrf_proof must be 80 bytes and vrf_output 32');
  if (target === undefined || target.operatorAddress === '' || ticket.candidatePoolSnapshotId.length !== 32 ||
      !bytesEqual(target.candidatePoolSnapshotId, ticket.candidatePoolSnapshotId)) {
    throw notInPool('the target is not a member reference of the ticket\'s candidate pool snapshot');
  }
  // reference_height is epoch * epoch_length of a positive epoch, so zero never passes; it is
  // refused here because the beacon read below is made at the ticket's height.
  if (ticket.referenceHeight === 0n) throw seedUnavailable('epoch zero has no beacon to seed it');

  const reads = p.cache === undefined ? p.reader : p.cache.reader(p.reader);
  const snapshotId = hash32Text(ticket.candidatePoolSnapshotId);
  // Started together: the wait is the slowest read, not their sum. The beacon is read at the
  // ticket's reference_height, which is then required to be the order's epoch start.
  const start = <T>(read: Promise<T>): Promise<T> => {
    read.catch(() => undefined);
    return read;
  };
  const epochLengthRead = start(reads.getEpochLengthBlocks());
  const beaconRead = start(reads.getBeacon(ticket.referenceHeight));
  const vrfKeyRead = start(reads.getBuilderVrfKey(ticket.builderAddress));
  const snapshotRead = start(reads.getCandidatePoolSnapshot(snapshotId));
  const memberRead = start(reads.getCandidatePoolSnapshotMember(snapshotId, target.operatorAddress, modelId, order.profileVersion));

  const epochLength = await epochLengthRead;
  const { epoch, referenceHeight } = dispatchEpochOf(order.earliestSubmitHeight, epochLength);
  if (ticket.vrfEpoch !== epoch) {
    throw dataError('DATA_OUTPUT_DISPATCH_VRF_EPOCH_MISMATCH', `the ticket is of VRF epoch ${ticket.vrfEpoch}, the order's epoch is ${epoch}`);
  }
  if (ticket.referenceHeight !== referenceHeight) {
    throw dataError('DATA_OUTPUT_DISPATCH_VRF_EPOCH_MISMATCH',
      `the ticket references height ${ticket.referenceHeight}, epoch ${epoch} starts at ${referenceHeight}`);
  }
  const beacon = await settled(beaconRead, () => seedUnavailable(`the chain has no beacon at ${referenceHeight}`));
  const seed = resolveDispatchEpochSeed(order.earliestSubmitHeight, epochLength, beacon);
  const alpha = dispatchVrfAlpha({ chainId: p.chainId, epoch, epochSeed: seed.seed, sessionId, orderSequence: order.orderSequence });

  const keyUnavailable = (why: string): TrueOpenError =>
    dataError('DATA_OUTPUT_DISPATCH_VRF_KEY_UNAVAILABLE', `VRF key of Builder ${ticket.builderAddress} for epoch ${epoch}: ${why}`);
  const noKey = (): TrueOpenError => keyUnavailable('none is registered');
  let vrfKey = await settled(vrfKeyRead, noKey);
  if (vrfKey.pendingFromEpoch !== undefined && vrfKey.pendingFromEpoch <= epoch) {
    // The chain activates a pending key at its epoch: an answer that still shows it pending is
    // older than that. Read once more; the pending key itself is never used.
    p.cache?.forgetBuilderVrfKey(ticket.builderAddress);
    vrfKey = await settled(reads.getBuilderVrfKey(ticket.builderAddress), noKey);
    if (vrfKey.pendingFromEpoch !== undefined && vrfKey.pendingFromEpoch <= epoch) {
      throw keyUnavailable(`the key pending from epoch ${vrfKey.pendingFromEpoch} is not active yet`);
    }
  }
  if (vrfKey.activeVrfPubKey.length !== ECVRF_PUBLIC_KEY_BYTES) throw keyUnavailable('there is no active key');
  if (vrfKey.activeFromEpoch > epoch) throw keyUnavailable(`the active key serves epochs from ${vrfKey.activeFromEpoch}`);
  if (!verifyDispatchVrf(vrfKey.activeVrfPubKey, alpha, ticket.vrfProof, ticket.vrfOutput)) {
    throw vrfInvalid('the proof does not verify, or vrf_output is not its output');
  }

  const snapshot = await settled(snapshotRead, () => notInPool(`the chain has no candidate pool snapshot ${snapshotId}`));
  if (snapshot.snapshotId !== snapshotId) throw notInPool(`the snapshot read for ${snapshotId} returned ${snapshot.snapshotId || 'unset'}`);
  if (snapshot.epoch !== epoch) throw notInPool(`snapshot ${snapshotId} is of epoch ${snapshot.epoch}, the order's epoch is ${epoch}`);
  if (!isPublishedSnapshotStatus(snapshot.status)) {
    throw notInPool(`snapshot ${snapshotId} is not a published snapshot (status ${snapshot.status || 'unset'})`);
  }
  const member = await settled(memberRead, () => notInPool(`the chain has no candidate pool snapshot ${snapshotId}`));
  if (!member.inPool) throw notInPool(`${target.operatorAddress} is not in snapshot ${snapshotId}`);
  // An in-pool member without its frozen weight inputs is an invalid snapshot, never a reason to
  // read current state (PHASE1_CONTRACT).
  if (member.weightInputsPresent === false) throw notInPool(`${target.operatorAddress} has no weight inputs in snapshot ${snapshotId}: the snapshot is invalid`);
  // Under both weight rules a zero weight is exactly an ineligible member for the profile.
  if (member.candidateWeight === 0n) throw notInPool(`${target.operatorAddress} has no weight for the order's model profile`);
  if (member.slot !== target.slot || member.slotVersion !== target.slotVersion) {
    throw notInPool(`${target.operatorAddress} holds slot ${member.slot} version ${member.slotVersion}, the ticket names slot ${target.slot} version ${target.slotVersion}`);
  }
}
