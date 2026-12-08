import { readFileSync } from 'node:fs';
import { fromBinary } from '@bufbuild/protobuf';
import { secp256k1 } from '@noble/curves/secp256k1';
import { DispatchResultHeaderV1Schema } from '../../src/gen/nexus/v1/dispatch_pb.js';
import type { DispatchResultHeaderV1 } from '../../src/gen/nexus/v1/dispatch_pb.js';
import { dispatchAcceptDigest, dispatchResultHeaderDigest, dispatchTicketDigest } from '../../src/output/dispatch-proof';
import { dispatchVrfAlpha, reduceDispatchRandomness } from '../../src/output/dispatch-draw';
import type { DispatchDrawReader } from '../../src/output/dispatch-draw';
import { ecvrfVerify } from '../../src/codec/ecvrf';
import { hash32Text } from '../../src/codec/hash32';
import { TrueOpenError } from '../../src/errors/errors';
import type { BeaconView, BuilderVrfKey, CandidatePoolSnapshotHeader, CandidatePoolSnapshotMember } from '../../src/types/hub';
import { fromHex, toHex } from '../../src/util/bytes';
import { ecvrfProve, ecvrfPublicKey } from './ecvrf-prove';

// An in-memory chain for the dispatch draw check, and tickets whose VRF fields verify against it.

export const DRAW_EPOCH_LENGTH = 100n;
/** The seed of the Builder VRF key the fixtures prove with (wire's published vector seed). */
export const DRAW_VRF_SEED: Uint8Array = new Uint8Array(32).fill(0x2a);
export const DRAW_MODEL_ID = `0x${'b'.repeat(64)}`;
export const DRAW_PROFILE_VERSION = 1n;

const notFound = (what: string): TrueOpenError => new TrueOpenError('CHAIN_REJECT', 'CHAIN_QUERY_NOT_FOUND', `${what} -> HTTP 404`);

export function proposerBeacon(height: bigint, randomness: Uint8Array): BeaconView {
  return { height, blockHash: `0x${'0'.repeat(64)}`, randomnessHex: toHex(randomness), sourceTag: 'proposer_vrf_v1', verified: true };
}

export interface DrawChain {
  readonly reader: DispatchDrawReader;
  /** Every read made, in order, as `<kind>:<argument>`. */
  readonly reads: string[];
  epochLength: bigint;
  readonly beacons: Map<bigint, BeaconView>;
  readonly vrfKeys: Map<string, BuilderVrfKey>;
  readonly snapshots: Map<string, CandidatePoolSnapshotHeader>;
  /** By `<snapshot>/<operator>/<model>/<profile version>`. */
  readonly members: Map<string, CandidatePoolSnapshotMember>;
  /** Milliseconds every read takes (0: resolves on the next microtask). */
  latencyMs: number;
}

export function drawChain(): DrawChain {
  const wait = async (): Promise<void> => {
    if (chain.latencyMs > 0) await new Promise((r) => setTimeout(r, chain.latencyMs));
  };
  const chain: DrawChain = {
    reads: [],
    epochLength: DRAW_EPOCH_LENGTH,
    beacons: new Map(),
    vrfKeys: new Map(),
    snapshots: new Map(),
    members: new Map(),
    latencyMs: 0,
    reader: {
      async getEpochLengthBlocks() {
        chain.reads.push('epochLength');
        await wait();
        return chain.epochLength;
      },
      async getBeacon(height) {
        chain.reads.push(`beacon:${height}`);
        await wait();
        const b = chain.beacons.get(height);
        if (b === undefined) throw notFound(`beacon ${height}`);
        return b;
      },
      async getBuilderVrfKey(builder) {
        chain.reads.push(`vrfKey:${builder}`);
        await wait();
        const k = chain.vrfKeys.get(builder);
        if (k === undefined) throw notFound(`vrf key ${builder}`);
        return k;
      },
      async getCandidatePoolSnapshot(id) {
        chain.reads.push(`snapshot:${id}`);
        await wait();
        const s = chain.snapshots.get(id);
        if (s === undefined) throw notFound(`snapshot ${id}`);
        return s;
      },
      async getCandidatePoolSnapshotMember(id, operator, modelId, profileVersion) {
        chain.reads.push(`member:${id}/${operator}/${modelId}/${profileVersion}`);
        await wait();
        if (!chain.snapshots.has(id)) throw notFound(`snapshot ${id}`);
        return chain.members.get(`${id}/${operator}/${modelId}/${profileVersion}`) ?? { inPool: false, slot: 0, slotVersion: 0n, candidateWeight: 0n, weightInputsPresent: false };
      },
    },
  };
  return chain;
}

export interface DrawOrder {
  readonly chainId: string;
  /** Raw 32 bytes. */
  readonly sessionId: Uint8Array;
  readonly orderSequence: bigint;
  readonly earliestSubmitHeight: bigint;
}

/** The VRF fields of a ticket for `order`, proven with `vrfSeed` over the epoch seed `epochSeed`. */
export function drawTicketFields(order: DrawOrder, epochSeed: Uint8Array, vrfSeed: Uint8Array = DRAW_VRF_SEED, epochLength = DRAW_EPOCH_LENGTH) {
  const epoch = order.earliestSubmitHeight / epochLength;
  const alpha = dispatchVrfAlpha({ chainId: order.chainId, epoch, epochSeed, sessionId: order.sessionId, orderSequence: order.orderSequence });
  const vrfProof = ecvrfProve(vrfSeed, alpha);
  const vrfOutput = reduceDispatchRandomness(ecvrfVerify(ecvrfPublicKey(vrfSeed), alpha, vrfProof)!);
  return { vrfEpoch: epoch, referenceHeight: epoch * epochLength, vrfProof, vrfOutput, randomnessScheme: 1 };
}

export interface DrawTarget {
  readonly builder: string;
  /** Raw 32 bytes. */
  readonly snapshotId: Uint8Array;
  readonly operator: string;
  readonly slot: number;
  readonly slotVersion: bigint;
}

/** Puts on `chain` everything a ticket for `order` naming `target` needs to pass the draw check. */
export function seedDrawChain(chain: DrawChain, order: DrawOrder, epochSeed: Uint8Array, target: DrawTarget, vrfSeed: Uint8Array = DRAW_VRF_SEED): void {
  const epoch = order.earliestSubmitHeight / chain.epochLength;
  const reference = epoch * chain.epochLength;
  const snapshotId = hash32Text(target.snapshotId);
  chain.beacons.set(reference, proposerBeacon(reference, epochSeed));
  chain.vrfKeys.set(target.builder, { activeVrfPubKey: ecvrfPublicKey(vrfSeed), activeFromEpoch: epoch, vrfAuthorizationNonce: 1n });
  chain.snapshots.set(snapshotId, { snapshotId, epoch, status: 'CANDIDATE_POOL_SNAPSHOT_STATUS_ACTIVE' });
  chain.members.set(`${snapshotId}/${target.operator}/${DRAW_MODEL_ID}/${DRAW_PROFILE_VERSION}`,
    { inPool: true, slot: target.slot, slotVersion: target.slotVersion, candidateWeight: 7n, weightInputsPresent: true });
}

interface WireDispatchDoc {
  readonly vectors: { readonly name: string; readonly protobuf_hex: string }[];
  readonly vrf: { readonly private_seed_hex: string; readonly proof_hex: string; readonly randomness_hex: string; readonly public_key_hex: string };
  readonly epoch_seed_derivation: { readonly earliest_submit_height: number; readonly epoch_length_blocks: number; readonly beacon_randomness_hex: string };
}

/** wire's vector key: its dispatch vectors are signed with 32 bytes of 0x01. */
export const WIRE_VECTOR_PRIV = new Uint8Array(32).fill(1);

/**
 * wire's published DispatchResultHeaderV1 vector with the VRF fields of wire's published VRF
 * vector put on its ticket (the header vector itself carries a placeholder proof), re-signed with
 * the vector key, and the chain that makes its draw verify. The ticket's chain, session and
 * sequence are those of wire's DispatchVrfInputV1 vector, so the proof is wire's own bytes.
 */
export function wireVectorHeader() {
  const doc = JSON.parse(readFileSync('third_party/wire/testdata/v1/task/dispatch_v1.json', 'utf8')) as WireDispatchDoc;
  const derivation = doc.epoch_seed_derivation;
  const epochSeed = fromHex(derivation.beacon_randomness_hex);
  const earliestSubmitHeight = BigInt(derivation.earliest_submit_height);
  const epochLength = BigInt(derivation.epoch_length_blocks);
  const sign = (digest: Uint8Array, priv = WIRE_VECTOR_PRIV): Uint8Array => secp256k1.sign(digest, priv).toCompactRawBytes();
  /** Re-signs the ticket, the accept (naming the ticket's new digest) and the header. */
  const resign = (h: DispatchResultHeaderV1): DispatchResultHeaderV1 => {
    const ticket = h.winnerTicket!;
    ticket.builderServiceSignature = sign(dispatchTicketDigest(ticket));
    h.accept!.dispatchTicketHash = dispatchTicketDigest(ticket);
    h.accept!.serviceSignature = sign(dispatchAcceptDigest(h.accept!));
    h.builderServiceSignature = new Uint8Array();
    h.builderServiceSignature = sign(dispatchResultHeaderDigest(h));
    return h;
  };
  const header = (): DispatchResultHeaderV1 => {
    const h = fromBinary(DispatchResultHeaderV1Schema, fromHex(doc.vectors.find((v) => v.name === 'nexus_v1_dispatchresultheaderv1')!.protobuf_hex));
    const ticket = h.winnerTicket!;
    ticket.vrfEpoch = earliestSubmitHeight / epochLength;
    ticket.referenceHeight = ticket.vrfEpoch * epochLength;
    ticket.vrfProof = fromHex(doc.vrf.proof_hex);
    ticket.vrfOutput = fromHex(doc.vrf.randomness_hex);
    return resign(h);
  };
  const h0 = header();
  const ticket = h0.winnerTicket!;
  const order: DrawOrder = { chainId: ticket.chainId, sessionId: ticket.sessionId, orderSequence: ticket.orderSequence, earliestSubmitHeight };
  const target: DrawTarget = {
    builder: ticket.builderAddress, snapshotId: ticket.candidatePoolSnapshotId, operator: ticket.target!.operatorAddress,
    slot: ticket.target!.slot, slotVersion: ticket.target!.slotVersion,
  };
  const chain = (): DrawChain => {
    const c = drawChain();
    c.epochLength = epochLength;
    seedDrawChain(c, order, epochSeed, target, fromHex(doc.vrf.private_seed_hex));
    return c;
  };
  return { header, resign, sign, chain, order, target, epochSeed, vrfPublicKey: fromHex(doc.vrf.public_key_hex) };
}
