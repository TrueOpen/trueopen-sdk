import { randomBytes } from '@noble/hashes/utils';
import { canonicalAccountAddressBytes } from '../codec/address';
import { hash32Text, strictHash32 } from '../codec/hash32';
import { base64ToBytes } from '../codec/wire';
import { TrueOpenError } from '../errors/errors';
import { bytesEqual, toHex } from '../util/bytes';
import type { ShieldWitnessInputNote } from './groth16';
import {
  SHIELD_MEMO_MAX_BYTES,
  SHIELD_MEMO_MIN_BYTES,
  createShieldMemoDecryptor,
  deriveShieldViewingKey,
} from './memo';
import type { ShieldMemoNoteKind, ShieldMemoPayload } from './memo';
import {
  ShieldMerkleTree,
  deriveNoteCommitment,
  deriveNoteSecret,
  deriveNullifier,
  deriveOwnerBinding,
  deriveShieldKeys,
  shieldRefundSaltV1,
} from './notes';
import type {
  ExportMerkleSnapshotOptions,
  ShieldKeyMaterial,
  ShieldMerkleTreeSnapshot,
} from './notes';
import { SHIELD_FIELD_BYTES } from './poseidon';
import type {
  ShieldNoteLeafView,
  ShieldRefundEventSource,
  ShieldRefundProvenanceView,
  ShieldRestReader,
} from './rest-reader';

export const DEFAULT_MIN_NOTE_AGE_BLOCKS = 10n;
export const DEFAULT_MIN_ANONYMITY_SET_DELTA = 5n;
export const DEFAULT_RELAY_JITTER_BASE_MS = 1_500;
export const DEFAULT_RELAY_JITTER_MIN_MS = 250;
export const DEFAULT_RELAY_JITTER_MAX_MS = 60_000;
export const SHIELD_ANONYMITY_SET_INSUFFICIENT = 'SHIELD_ANONYMITY_SET_INSUFFICIENT' as const;
export const SHIELD_ANONYMITY_SET_METADATA_MISSING = 'SHIELD_ANONYMITY_SET_METADATA_MISSING' as const;

// 72-byte minimum memo always encodes to >= 96 base64 characters.
const MIN_MEMO_BASE64_CHARS = 96;
const ZERO32 = new Uint8Array(SHIELD_FIELD_BYTES);

function invalidScanner(why: string): TrueOpenError {
  return new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SHIELD_INVALID', `shield scanner: ${why}`);
}

export interface RecommendRelayJitterOptions {
  /** Number of missing peer leaves (`minAnonymitySetDelta - peerLeavesAddedSinceInsert`), `>= 1`. */
  readonly anonymityDeficit?: number;
  /** Base mean delay in milliseconds for `deficit == 1` (default `1500` ms). */
  readonly baseDelayMs?: number;
  /** Minimum positive jitter floor in milliseconds (default `250` ms). */
  readonly minDelayMs?: number;
  /** Maximum jitter cap in milliseconds (default `60000` ms). */
  readonly maxDelayMs?: number;
}

/**
 * Draws a cryptographically randomized exponential backoff jitter delay (`ms`) using CSPRNG
 * (`@noble/hashes/utils` `randomBytes`, never `Math.random()`) to break timing correlation
 * when anonymity-set growth is low or before relaying a spend.
 */
export function recommendRelayJitterMs(options?: RecommendRelayJitterOptions): number {
  const deficitRaw = options?.anonymityDeficit ?? 1;
  const deficit = Number.isFinite(deficitRaw) && deficitRaw > 1 ? Math.min(Math.floor(deficitRaw), 10) : 1;
  const baseMs = options?.baseDelayMs ?? DEFAULT_RELAY_JITTER_BASE_MS;
  const minMs = options?.minDelayMs ?? DEFAULT_RELAY_JITTER_MIN_MS;
  const maxMs = options?.maxDelayMs ?? DEFAULT_RELAY_JITTER_MAX_MS;
  if (!(baseMs > 0) || !(minMs >= 0) || !(maxMs >= minMs)) {
    throw invalidScanner('invalid relay jitter delay bounds');
  }

  // Uniform u in (0, 1) with 53-bit precision from CSPRNG.
  const rnd = randomBytes(8);
  const hi21 = ((rnd[0]! & 0x1f) << 16) | (rnd[1]! << 8) | rnd[2]!;
  const lo32 = ((rnd[3]! << 24) | (rnd[4]! << 16) | (rnd[5]! << 8) | rnd[6]!) >>> 0;
  const mantissa53 = hi21 * 4294967296 + lo32;
  // Map into open interval (0, 1) so Math.log(u) is strictly finite and negative.
  const u = (mantissa53 + 1) / (9007199254740992 + 1);

  const meanMs = Math.min(maxMs, baseMs * 2 ** (deficit - 1));
  const sample = Math.round(-meanMs * Math.log(u));
  return Math.max(minMs, Math.min(maxMs, sample));
}

export type SpendPrivacyWaitReason = 'INSUFFICIENT_BLOCK_AGE' | 'LOW_ANONYMITY_SET_DELTA';

export interface SpendPrivacyPolicy {
  /** Required block age `currentHeight - insertedHeight` (default `10n`). */
  readonly minNoteAgeBlocks?: bigint;
  /** Required peer leaves inserted into the pool after this note (default `5n`). */
  readonly minAnonymitySetDelta?: bigint;
  /** Base mean jitter delay in ms when anonymity delta is low (default `1500`). */
  readonly baseJitterMs?: number;
  /** Minimum jitter delay in ms when jitter is recommended (default `250`). */
  readonly minJitterMs?: number;
  /** Maximum jitter delay cap in ms (default `60000`). */
  readonly maxJitterMs?: number;
  /** When `true`, recommends a non-zero anti-correlation timing jitter even when ready. */
  readonly alwaysJitter?: boolean;
}

export type AnonymitySetPolicy = SpendPrivacyPolicy;

export interface EvaluateSpendPrivacyInput extends SpendPrivacyPolicy {
  readonly noteLeafIndex: bigint;
  readonly noteInsertedHeight: bigint;
  readonly currentHeight: bigint;
  readonly currentTreeLeafCount: bigint;
  /**
   * Number of leaves inserted AFTER `noteLeafIndex` that also belong to this same wallet
   * (excluded from `peerLeavesAddedSinceInsert` so self-churn never inflates the anonymity delta).
   */
  readonly ownLeavesInsertedAfterNote?: bigint;
}

export interface SpendPrivacyEvaluation {
  readonly ready: boolean;
  readonly ageSatisfied: boolean;
  readonly anonymityDeltaSatisfied: boolean;
  readonly blockAge: bigint;
  readonly minNoteAgeBlocks: bigint;
  readonly totalLeavesAddedSinceInsert: bigint;
  readonly peerLeavesAddedSinceInsert: bigint;
  readonly minAnonymitySetDelta: bigint;
  /** `0` when ready (unless `alwaysJitter: true`), or CSPRNG exponential backoff delay (`ms`) when anonymity delta is low. */
  readonly recommendedJitterMs: number;
  readonly reasons: readonly SpendPrivacyWaitReason[];
}

/**
 * Evaluates dual-threshold spend privacy readiness for a shielded note:
 * 1. `blockAge >= minNoteAgeBlocks` (consensus spendability + block cooling), AND
 * 2. `peerLeavesAddedSinceInsert >= minAnonymitySetDelta` (real peer anonymity-set growth),
 * returning a CSPRNG exponential backoff jitter recommendation whenever anonymity delta is low.
 */
export function evaluateSpendPrivacy(input: EvaluateSpendPrivacyInput): SpendPrivacyEvaluation {
  const minNoteAgeBlocks = input.minNoteAgeBlocks ?? DEFAULT_MIN_NOTE_AGE_BLOCKS;
  const minAnonymitySetDelta = input.minAnonymitySetDelta ?? DEFAULT_MIN_ANONYMITY_SET_DELTA;
  if (minNoteAgeBlocks < 0n) throw invalidScanner('minNoteAgeBlocks must be >= 0');
  if (minAnonymitySetDelta < 0n) throw invalidScanner('minAnonymitySetDelta must be >= 0');
  if (input.noteLeafIndex < 0n) throw invalidScanner('noteLeafIndex must be >= 0');

  const blockAge =
    input.currentHeight > input.noteInsertedHeight
      ? input.currentHeight - input.noteInsertedHeight
      : 0n;
  const ageSatisfied = blockAge >= minNoteAgeBlocks;

  const totalLeavesAddedSinceInsert =
    input.currentTreeLeafCount > input.noteLeafIndex + 1n
      ? input.currentTreeLeafCount - (input.noteLeafIndex + 1n)
      : 0n;
  const ownAfter = input.ownLeavesInsertedAfterNote ?? 0n;
  const peerLeavesAddedSinceInsert =
    totalLeavesAddedSinceInsert > ownAfter ? totalLeavesAddedSinceInsert - ownAfter : 0n;
  const anonymityDeltaSatisfied = peerLeavesAddedSinceInsert >= minAnonymitySetDelta;

  const reasons: SpendPrivacyWaitReason[] = [];
  if (!ageSatisfied) reasons.push('INSUFFICIENT_BLOCK_AGE');
  if (!anonymityDeltaSatisfied) reasons.push('LOW_ANONYMITY_SET_DELTA');

  const ready = ageSatisfied && anonymityDeltaSatisfied;
  let recommendedJitterMs = 0;
  if (!anonymityDeltaSatisfied) {
    const deficitBig = minAnonymitySetDelta - peerLeavesAddedSinceInsert;
    const deficit = deficitBig > 10n ? 10 : Number(deficitBig);
    recommendedJitterMs = recommendRelayJitterMs({
      anonymityDeficit: deficit,
      ...(input.baseJitterMs !== undefined ? { baseDelayMs: input.baseJitterMs } : {}),
      ...(input.minJitterMs !== undefined ? { minDelayMs: input.minJitterMs } : {}),
      ...(input.maxJitterMs !== undefined ? { maxDelayMs: input.maxJitterMs } : {}),
    });
  } else if (input.alwaysJitter) {
    recommendedJitterMs = recommendRelayJitterMs({
      anonymityDeficit: 1,
      ...(input.baseJitterMs !== undefined ? { baseDelayMs: input.baseJitterMs } : {}),
      ...(input.minJitterMs !== undefined ? { minDelayMs: input.minJitterMs } : {}),
      ...(input.maxJitterMs !== undefined ? { maxDelayMs: input.maxJitterMs } : {}),
    });
  }

  return {
    ready,
    ageSatisfied,
    anonymityDeltaSatisfied,
    blockAge,
    minNoteAgeBlocks,
    totalLeavesAddedSinceInsert,
    peerLeavesAddedSinceInsert,
    minAnonymitySetDelta,
    recommendedJitterMs,
    reasons,
  };
}

export interface TrackedShieldNote {
  readonly leafIndex: bigint;
  readonly insertedHeight: bigint;
  readonly noteKind: ShieldMemoNoteKind;
  readonly amount: bigint;
  readonly rho: Uint8Array;
  readonly salt: Uint8Array;
  readonly ownerBinding: Uint8Array;
  readonly commitment: Uint8Array;
  readonly commitmentHex: string;
  readonly nullifier: Uint8Array;
  readonly nullifierHex: string;
  readonly refundProvenance?: ShieldRefundProvenanceView;
  readonly meta?: Uint8Array;
  spent: boolean;
  spentHeight?: bigint;
}

export interface ShieldScanStats {
  readonly scannedLeaves: number;
  readonly candidateMemoLeaves: number;
  readonly decryptedMemos: number;
  readonly verifiedOwnedNotes: number;
  readonly commitmentMismatches: number;
}

export interface ShieldScanResult {
  readonly newlyDiscovered: readonly TrackedShieldNote[];
  readonly stats: ShieldScanStats;
}

export interface ShieldSyncScanResult extends ShieldScanResult {
  readonly inserted: number;
  readonly leafCount: bigint;
  readonly root: Uint8Array;
}

export interface ShieldWalletScannerConfig {
  /** 32-byte canonical spend secret `sk` (derives `(pk, nk)` and symmetric `viewingKey`). */
  readonly spendSecret: Uint8Array;
  /** Depositor account address (bech32 `trueopen1...` or 20-byte raw address). */
  readonly depositAddress: string | Uint8Array;
  /** Chain ID used to derive deterministic `shieldRefundSaltV1` on session refund leaves. */
  readonly chainId: string;
  /** Optional pre-existing or snapshot-restored local Merkle tree. */
  readonly tree?: ShieldMerkleTree;
  /**
   * Optional known session refund amounts keyed by `leafIndex.toString()` or
   * `${sessionIdHex.toLowerCase()}:${payoutSeq.toString()}`, used when a session's
   * `refund_encrypted_memo` was pre-created at `CreateShieldedSession` with a placeholder amount.
   */
  readonly knownRefundAmounts?: ReadonlyMap<string, bigint>;
  /**
   * Optional block-level `EventShieldRefundNoteInserted` source (`D/F-1`) used by `syncFromReader`
   * to auto-discover and cryptographically verify session refund amounts for owned refund leaves.
   */
  readonly refundEventSource?: ShieldRefundEventSource;
}

/**
 * High-speed local shielded wallet recovery and note-tracking engine:
 * - Filters on-chain memos via the `2-Byte View Tag` (`tryDecryptShieldMemo`), skipping `99.9985%`
 *   of foreign leaves in ~80ns without invoking AES-256-GCM or Poseidon commitment checks;
 * - Cryptographically verifies recovered `(amount, owner_binding, salt)` against on-chain
 *   `noteCommitment` (supporting both normal/change `salt = 0` and session refund `shieldRefundSaltV1`);
 * - Maintains local `ShieldMerkleTree` state (with instant snapshot export/import) and evaluates
 *   spend privacy readiness without ever issuing linkable single-leaf RPC queries.
 */
export class ShieldWalletScanner {
  readonly keys: ShieldKeyMaterial;
  readonly viewingKey: Uint8Array;
  readonly depositAddressBytes: Uint8Array;
  readonly chainId: string;
  readonly tree: ShieldMerkleTree;

  private readonly memoDecryptor: (memo: Uint8Array) => ShieldMemoPayload | null;
  private readonly notesByLeaf = new Map<bigint, TrackedShieldNote>();
  private readonly leafByNullifierHex = new Map<string, bigint>();
  private readonly knownRefundAmounts = new Map<string, bigint>();
  private readonly refundEventSource: ShieldRefundEventSource | undefined;
  private totalStats: {
    scannedLeaves: number;
    candidateMemoLeaves: number;
    decryptedMemos: number;
    verifiedOwnedNotes: number;
    commitmentMismatches: number;
  } = {
    scannedLeaves: 0,
    candidateMemoLeaves: 0,
    decryptedMemos: 0,
    verifiedOwnedNotes: 0,
    commitmentMismatches: 0,
  };

  constructor(config: ShieldWalletScannerConfig) {
    if (typeof config.chainId !== 'string' || config.chainId === '') {
      throw invalidScanner('chainId must be non-empty');
    }
    this.keys = deriveShieldKeys(config.spendSecret);
    this.viewingKey = deriveShieldViewingKey(config.spendSecret);
    this.memoDecryptor = createShieldMemoDecryptor(this.viewingKey);
    this.depositAddressBytes =
      config.depositAddress instanceof Uint8Array
        ? config.depositAddress.length === 20
          ? new Uint8Array(config.depositAddress)
          : (() => {
              throw invalidScanner(`depositAddress must be 20 bytes, got ${config.depositAddress.length}`);
            })()
        : canonicalAccountAddressBytes('deposit_address', config.depositAddress);
    this.chainId = config.chainId;
    this.tree = config.tree ?? new ShieldMerkleTree();
    if (config.knownRefundAmounts !== undefined) {
      for (const [k, v] of config.knownRefundAmounts.entries()) {
        this.knownRefundAmounts.set(k.toLowerCase(), v);
      }
    }
    this.refundEventSource = config.refundEventSource;
  }

  get cumulativeStats(): ShieldScanStats {
    return { ...this.totalStats };
  }

  /** Exports all known / auto-discovered session refund amounts for encrypted state persistence. */
  exportKnownRefundAmounts(): Map<string, bigint> {
    return new Map(this.knownRefundAmounts);
  }

  /**
   * Registers an observed on-chain session refund amount (e.g. from session settlement or event)
   * so refund leaves whose memo was pre-encrypted at session creation with `amount = 0n` verify cleanly.
   */
  registerKnownRefundAmount(
    key: { readonly leafIndex: bigint } | { readonly sessionId: string; readonly payoutSeq: bigint },
    amount: bigint,
  ): void {
    if (amount < 0n) throw invalidScanner('refund amount must be non-negative');
    if ('leafIndex' in key) {
      this.knownRefundAmounts.set(key.leafIndex.toString(10), amount);
    } else {
      const normSession = hash32Text(strictHash32('session_id', key.sessionId)).toLowerCase();
      this.knownRefundAmounts.set(`${normSession}:${key.payoutSeq.toString(10)}`, amount);
    }
  }

  /**
   * Scans a batch of `ShieldNoteLeafView` items, optionally appending contiguous commitments
   * into `this.tree` (`appendToTree` defaults to `true`), filtering via the `2-Byte View Tag`,
   * and verifying `noteCommitment` before recording owned notes.
   */
  scanLeaves(
    leaves: readonly ShieldNoteLeafView[],
    options?: { readonly appendToTree?: boolean },
  ): ShieldScanResult {
    const appendToTree = options?.appendToTree ?? true;
    const newlyDiscovered: TrackedShieldNote[] = [];
    let scannedLeaves = 0;
    let candidateMemoLeaves = 0;
    let decryptedMemos = 0;
    let verifiedOwnedNotes = 0;
    let commitmentMismatches = 0;

    for (let i = 0; i < leaves.length; i++) {
      const leaf = leaves[i]!;
      const onChainCm = strictHash32('note_commitment', leaf.noteCommitment);

      if (appendToTree) {
        if (leaf.leafIndex === this.tree.leafCount) {
          this.tree.insert(onChainCm);
        } else if (leaf.leafIndex >= this.tree.leafCount) {
          throw invalidScanner(
            `non-contiguous leaf_index ${leaf.leafIndex.toString(10)} (expected ${this.tree.leafCount.toString(10)})`,
          );
        }
      }

      scannedLeaves++;
      const b64 = leaf.encryptedMemoBase64;
      if (b64.length < MIN_MEMO_BASE64_CHARS) {
        continue;
      }
      let memoBytes: Uint8Array;
      try {
        memoBytes = base64ToBytes(b64);
      } catch {
        continue;
      }
      if (memoBytes.length < SHIELD_MEMO_MIN_BYTES || memoBytes.length > SHIELD_MEMO_MAX_BYTES) {
        continue;
      }
      candidateMemoLeaves++;

      const payload = this.memoDecryptor(memoBytes);
      if (payload === null) {
        continue;
      }
      decryptedMemos++;

      const tracked = this.verifyAndTrackNote(leaf, onChainCm, payload);
      if (tracked === null) {
        commitmentMismatches++;
        continue;
      }
      verifiedOwnedNotes++;
      newlyDiscovered.push(tracked);
    }

    this.totalStats.scannedLeaves += scannedLeaves;
    this.totalStats.candidateMemoLeaves += candidateMemoLeaves;
    this.totalStats.decryptedMemos += decryptedMemos;
    this.totalStats.verifiedOwnedNotes += verifiedOwnedNotes;
    this.totalStats.commitmentMismatches += commitmentMismatches;

    return {
      newlyDiscovered,
      stats: {
        scannedLeaves,
        candidateMemoLeaves,
        decryptedMemos,
        verifiedOwnedNotes,
        commitmentMismatches,
      },
    };
  }

  /**
   * Ultra-fast batch scan over raw binary `Uint8Array` memos using `tryDecryptShieldMemo`
   * (`2-Byte View Tag` filter), returning `{ index, payload }` for every matching memo.
   */
  scanRawMemos(
    memos: readonly Uint8Array[],
  ): readonly { readonly index: number; readonly payload: ShieldMemoPayload }[] {
    const hits: { readonly index: number; readonly payload: ShieldMemoPayload }[] = [];
    const dec = this.memoDecryptor;
    for (let i = 0; i < memos.length; i++) {
      const payload = dec(memos[i]!);
      if (payload !== null) {
        hits.push({ index: i, payload });
      }
    }
    return hits;
  }

  /**
   * Incrementally syncs sequential `Query.Notes` pages from `this.tree.leafCount` via a
   * privacy-preserving `ShieldRestReader` (zero single-leaf linkable queries!), updating
   * `this.tree` and recovering all newly inserted owned notes.
   */
  async syncFromReader(
    reader: Pick<ShieldRestReader, 'getNotes'>,
    options?: {
      readonly limit?: number;
      readonly signal?: AbortSignal;
      readonly refundEventSource?: ShieldRefundEventSource;
    },
  ): Promise<ShieldSyncScanResult> {
    let inserted = 0;
    const allNew: TrackedShieldNote[] = [];
    let scannedLeaves = 0;
    let candidateMemoLeaves = 0;
    let decryptedMemos = 0;
    let verifiedOwnedNotes = 0;
    let commitmentMismatches = 0;
    const eventSource = options?.refundEventSource ?? this.refundEventSource;
    const fetchedRefundHeights = new Set<bigint>();

    for (;;) {
      const page = await reader.getNotes(this.tree.leafCount, {
        ...(options?.limit !== undefined ? { limit: options.limit } : {}),
        ...(options?.signal !== undefined ? { signal: options.signal } : {}),
      });
      const startTreeCount = this.tree.leafCount;
      for (const note of page.notes) {
        if (note.leafIndex !== this.tree.leafCount) {
          throw new TrueOpenError(
            'CHAIN_REJECT',
            'CHAIN_QUERY_MALFORMED',
            `chain query returned malformed notes leaf_index ${note.leafIndex} where ${this.tree.leafCount} was expected`,
          );
        }
        const batchRes = this.scanLeaves([note], { appendToTree: true });
        scannedLeaves += batchRes.stats.scannedLeaves;
        candidateMemoLeaves += batchRes.stats.candidateMemoLeaves;
        decryptedMemos += batchRes.stats.decryptedMemos;
        verifiedOwnedNotes += batchRes.stats.verifiedOwnedNotes;
        commitmentMismatches += batchRes.stats.commitmentMismatches;
        allNew.push(...batchRes.newlyDiscovered);

        // D/F-1: If local 2-Byte View Tag + AES-256-GCM decryption confirmed this wallet owns a
        // session refund leaf whose memo carries placeholder amount 0n, auto-discover the block's
        // public EventShieldRefundNoteInserted events once per block height and verify commitment!
        if (
          eventSource !== undefined &&
          note.refundProvenance !== undefined &&
          batchRes.stats.decryptedMemos === 1 &&
          batchRes.stats.commitmentMismatches === 1 &&
          note.insertedHeight > 0n
        ) {
          if (!fetchedRefundHeights.has(note.insertedHeight)) {
            fetchedRefundHeights.add(note.insertedHeight);
            const events = await eventSource(note.insertedHeight, options?.signal);
            for (const ev of events) {
              this.registerKnownRefundAmount({ leafIndex: ev.leafIndex }, ev.amount);
              if (ev.sessionId !== undefined && ev.payoutSeq !== undefined && ev.payoutSeq >= 1n) {
                this.registerKnownRefundAmount(
                  { sessionId: ev.sessionId, payoutSeq: ev.payoutSeq },
                  ev.amount,
                );
              }
            }
          }
          const recovered = this.tryRecoverOwnedLeafAfterEventDiscovery(note);
          if (recovered !== null) {
            commitmentMismatches--;
            this.totalStats.commitmentMismatches--;
            verifiedOwnedNotes++;
            this.totalStats.verifiedOwnedNotes++;
            allNew.push(recovered);
          }
        }
      }
      inserted += Number(this.tree.leafCount - startTreeCount);
      if (page.nextPageTokenBase64 === '') break;
      if (page.notes.length === 0) {
        throw new TrueOpenError(
          'CHAIN_REJECT',
          'CHAIN_QUERY_MALFORMED',
          'chain query returned malformed notes page with no notes but a next_page_token',
        );
      }
    }

    return {
      inserted,
      leafCount: this.tree.leafCount,
      root: this.tree.root,
      newlyDiscovered: allNew,
      stats: {
        scannedLeaves,
        candidateMemoLeaves,
        decryptedMemos,
        verifiedOwnedNotes,
        commitmentMismatches,
      },
    };
  }

  private tryRecoverOwnedLeafAfterEventDiscovery(leaf: ShieldNoteLeafView): TrackedShieldNote | null {
    const b64 = leaf.encryptedMemoBase64;
    if (b64.length < MIN_MEMO_BASE64_CHARS) return null;
    let memoBytes: Uint8Array;
    try {
      memoBytes = base64ToBytes(b64);
    } catch {
      return null;
    }
    if (memoBytes.length < SHIELD_MEMO_MIN_BYTES || memoBytes.length > SHIELD_MEMO_MAX_BYTES) {
      return null;
    }
    const payload = this.memoDecryptor(memoBytes);
    if (payload === null) return null;
    const onChainCm = strictHash32('note_commitment', leaf.noteCommitment);
    return this.verifyAndTrackNote(leaf, onChainCm, payload);
  }

  private verifyAndTrackNote(
    leaf: ShieldNoteLeafView,
    onChainCommitment: Uint8Array,
    payload: ShieldMemoPayload,
  ): TrackedShieldNote | null {
    const existing = this.notesByLeaf.get(leaf.leafIndex);
    if (existing !== undefined) {
      return existing;
    }

    const noteSecret = deriveNoteSecret(this.keys.pk, payload.rho);
    const ownerBinding = deriveOwnerBinding(this.depositAddressBytes, noteSecret);
    const salt =
      leaf.refundProvenance !== undefined
        ? shieldRefundSaltV1(
            this.chainId,
            leaf.refundProvenance.sessionId,
            leaf.refundProvenance.payoutSeq,
          ).fr253
        : ZERO32;

    let verifiedAmount: bigint | undefined;
    const directCm = deriveNoteCommitment(payload.amount, ownerBinding, salt);
    if (bytesEqual(directCm, onChainCommitment)) {
      verifiedAmount = payload.amount;
    } else if (leaf.refundProvenance !== undefined) {
      const normSession = hash32Text(strictHash32('session_id', leaf.refundProvenance.sessionId)).toLowerCase();
      const byLeaf = this.knownRefundAmounts.get(leaf.leafIndex.toString(10));
      const bySessionSeq = this.knownRefundAmounts.get(
        `${normSession}:${leaf.refundProvenance.payoutSeq.toString(10)}`,
      );
      for (const candidate of [byLeaf, bySessionSeq]) {
        if (candidate !== undefined) {
          const cm = deriveNoteCommitment(candidate, ownerBinding, salt);
          if (bytesEqual(cm, onChainCommitment)) {
            verifiedAmount = candidate;
            break;
          }
        }
      }
    }

    if (verifiedAmount === undefined || verifiedAmount === 0n) {
      return null;
    }

    const nullifier = deriveNullifier(this.keys.nk, payload.rho, leaf.leafIndex);
    const nullifierHex = hash32Text(nullifier);
    const tracked: TrackedShieldNote = {
      leafIndex: leaf.leafIndex,
      insertedHeight: leaf.insertedHeight,
      noteKind: payload.noteKind,
      amount: verifiedAmount,
      rho: new Uint8Array(payload.rho),
      salt: new Uint8Array(salt),
      ownerBinding,
      commitment: new Uint8Array(onChainCommitment),
      commitmentHex: hash32Text(onChainCommitment),
      nullifier,
      nullifierHex,
      ...(leaf.refundProvenance !== undefined ? { refundProvenance: leaf.refundProvenance } : {}),
      ...(payload.meta !== undefined ? { meta: new Uint8Array(payload.meta) } : {}),
      spent: false,
    };

    this.notesByLeaf.set(leaf.leafIndex, tracked);
    this.leafByNullifierHex.set(toHex(nullifier), leaf.leafIndex);
    return tracked;
  }

  /** Marks a tracked note spent by its 32-byte nullifier (or `0x` Hash32 string). */
  markNullifierSpent(nullifier: Uint8Array | string, spentHeight?: bigint): boolean {
    const raw =
      nullifier instanceof Uint8Array ? nullifier : strictHash32('nullifier', nullifier);
    const leafIdx = this.leafByNullifierHex.get(toHex(raw));
    if (leafIdx === undefined) return false;
    const note = this.notesByLeaf.get(leafIdx);
    if (note === undefined) return false;
    note.spent = true;
    if (spentHeight !== undefined) {
      note.spentHeight = spentHeight;
    }
    return true;
  }

  /**
   * Directly records an already-verified self-created note (e.g. a change note whose
   * `(amount, rho, ownerBinding, commitment)` were computed locally during `ShieldedSessionManager`
   * background pre-proving), skipping redundant base64 + AES-256-GCM decryption and Poseidon
   * commitment re-derivation on the foreground session checkout path.
   */
  recordKnownOwnedNote(params: {
    readonly leafIndex: bigint;
    readonly insertedHeight: bigint;
    readonly noteKind: ShieldMemoNoteKind;
    readonly amount: bigint;
    readonly rho: Uint8Array;
    readonly ownerBinding: Uint8Array;
    readonly commitment: Uint8Array;
    readonly salt?: Uint8Array;
    readonly appendToTree?: boolean;
  }): TrackedShieldNote {
    const appendToTree = params.appendToTree ?? true;
    if (appendToTree) {
      if (params.leafIndex === this.tree.leafCount) {
        this.tree.insert(params.commitment);
      } else if (params.leafIndex > this.tree.leafCount) {
        throw invalidScanner(
          `non-contiguous leaf_index ${params.leafIndex.toString(10)} (expected ${this.tree.leafCount.toString(10)})`,
        );
      }
    }
    const existing = this.notesByLeaf.get(params.leafIndex);
    if (existing !== undefined) return existing;

    const nullifier = deriveNullifier(this.keys.nk, params.rho, params.leafIndex);
    const tracked: TrackedShieldNote = {
      leafIndex: params.leafIndex,
      insertedHeight: params.insertedHeight,
      noteKind: params.noteKind,
      amount: params.amount,
      rho: new Uint8Array(params.rho),
      salt: params.salt !== undefined ? new Uint8Array(params.salt) : new Uint8Array(ZERO32),
      ownerBinding: new Uint8Array(params.ownerBinding),
      commitment: new Uint8Array(params.commitment),
      commitmentHex: hash32Text(params.commitment),
      nullifier,
      nullifierHex: hash32Text(nullifier),
      spent: false,
    };
    this.notesByLeaf.set(params.leafIndex, tracked);
    this.leafByNullifierHex.set(toHex(nullifier), params.leafIndex);
    return tracked;
  }

  getNote(leafIndex: bigint): TrackedShieldNote | undefined {
    return this.notesByLeaf.get(leafIndex);
  }

  getTrackedNotes(): TrackedShieldNote[] {
    return [...this.notesByLeaf.values()].sort((a, b) =>
      a.leafIndex < b.leafIndex ? -1 : a.leafIndex > b.leafIndex ? 1 : 0,
    );
  }

  /**
   * Returns unspent tracked notes, optionally filtered to only those satisfying dual-threshold
   * spend privacy (`blockAge >= minNoteAgeBlocks` AND `peerLeavesAddedSinceInsert >= minAnonymitySetDelta`)
   * when `currentHeight` is provided.
   */
  getSpendableNotes(
    options?: SpendPrivacyPolicy & { readonly currentHeight?: bigint },
  ): TrackedShieldNote[] {
    const unspent = this.getTrackedNotes().filter((n) => !n.spent);
    if (options?.currentHeight === undefined) {
      return unspent;
    }
    return unspent.filter(
      (n) => this.evaluateNoteSpendPrivacy(n.leafIndex, options.currentHeight!, options).ready,
    );
  }

  /** Total unspent balance in atomic units across tracked notes. */
  getSpendableBalance(
    options?: SpendPrivacyPolicy & { readonly currentHeight?: bigint },
  ): bigint {
    return this.getSpendableNotes(options).reduce((acc, n) => acc + n.amount, 0n);
  }

  /**
   * Evaluates spend privacy readiness for a tracked note at `leafIndex`, automatically excluding
   * subsequent leaves belonging to this same wallet from `peerLeavesAddedSinceInsert`.
   */
  evaluateNoteSpendPrivacy(
    leafIndex: bigint,
    currentHeight: bigint,
    policy?: SpendPrivacyPolicy,
  ): SpendPrivacyEvaluation {
    const note = this.notesByLeaf.get(leafIndex);
    if (note === undefined) {
      throw invalidScanner(`tracked note at leafIndex ${leafIndex.toString(10)} not found`);
    }
    let ownAfter = 0n;
    for (const other of this.notesByLeaf.values()) {
      if (other.leafIndex > leafIndex && other.leafIndex < this.tree.leafCount) {
        ownAfter++;
      }
    }
    return evaluateSpendPrivacy({
      ...policy,
      noteLeafIndex: note.leafIndex,
      noteInsertedHeight: note.insertedHeight,
      currentHeight,
      currentTreeLeafCount: this.tree.leafCount,
      ownLeavesInsertedAfterNote: ownAfter,
    });
  }

  /**
   * Builds a `ShieldWitnessInputNote` locally from `this.tree.proof(leafIndex, atLeafCount)`
   * without issuing any linkable RPC request.
   */
  buildInputWitness(leafIndex: bigint, atLeafCount?: bigint): ShieldWitnessInputNote {
    const note = this.notesByLeaf.get(leafIndex);
    if (note === undefined) {
      throw invalidScanner(`tracked note at leafIndex ${leafIndex.toString(10)} not found`);
    }
    const proof = this.tree.proof(leafIndex, atLeafCount);
    return {
      amount: note.amount,
      rho: note.rho,
      salt: note.salt,
      leafIndex: note.leafIndex,
      pathElements: proof.pathElements,
      nullifier: note.nullifier,
    };
  }

  /**
   * Exports `this.tree` snapshot, automatically pinning all currently unspent tracked notes
   * when `compact: true` so their Merkle paths stay locally provable across restarts.
   */
  exportTreeSnapshot(options?: ExportMerkleSnapshotOptions): ShieldMerkleTreeSnapshot {
    const treeCount = this.tree.leafCount;
    const unspentIndices = this.getSpendableNotes()
      .map((n) => n.leafIndex)
      .filter((idx) => idx < treeCount);
    const mergedPinned = options?.pinnedLeafIndices
      ? [...new Set([...unspentIndices, ...options.pinnedLeafIndices.filter((idx) => idx < treeCount)])]
      : unspentIndices;
    return this.tree.exportSnapshot({
      ...options,
      pinnedLeafIndices: mergedPinned,
    });
  }
}
