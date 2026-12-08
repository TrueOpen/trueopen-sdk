import { randomBytes } from '@noble/hashes/utils';
import { canonicalAccountAddressBytes, canonicalOperatorAddressBytes } from '../codec/address';
import { boolByte, canonicalFrameBytes, uint32BE, uint64BE } from '../codec/domain-hash';
import { sha256 } from '../codec/hash';
import { hash32Text, strictHash32 } from '../codec/hash32';
import { base64ToBytes, bytesToBase64 } from '../codec/wire';
import { TrueOpenError } from '../errors/errors';
import type { SessionKeyGrant } from '../transport/task-msgs';
import { validateGrant } from '../transport/task-msgs';
import { bytesEqual } from '../util/bytes';
import {
  BN254_FR_MODULUS,
  SHIELD_FIELD_BYTES,
  addressToFrBytes,
  bytes32ToFr253,
  bytesToCanonicalFr,
  isCanonicalFrBytes,
  isZero32,
  poseidonHashBytes,
  uint64ToFrBytes,
  validateCanonicalFrBytes,
} from './poseidon';

export const SHIELD_MERKLE_DEPTH = 32;
export const SHIELD_PROOF_BYTES = 128;
/** Tree capacity and the exclusive upper bound of a leaf_index (2^32). */
export const SHIELD_MAX_LEAVES = 1n << 32n;

export const DOMAIN_SPEND_PK = 1n;
export const DOMAIN_NULLIFIER_KEY = 2n;
export const DOMAIN_NOTE_SECRET = 3n;
export const DOMAIN_NULLIFIER = 4n;

export const SHIELD_CREATE_SESSION_BINDING_DOMAIN = 'TRUEOPEN_SHIELD_CREATE_SESSION_BINDING_V1';
export const SHIELD_DEPOSIT_SESSION_BINDING_DOMAIN = 'TRUEOPEN_SHIELD_DEPOSIT_SESSION_BINDING_V1';
export const SHIELD_MERGE_SPLIT_BINDING_DOMAIN = 'TRUEOPEN_SHIELD_MERGE_SPLIT_BINDING_V1';
export const SHIELD_WITHDRAW_BINDING_DOMAIN = 'TRUEOPEN_SHIELD_WITHDRAW_BINDING_V1';
export const SHIELD_REFUND_SALT_DOMAIN = 'TRUEOPEN_SHIELD_REFUND_SALT_V1';

const enc = new TextEncoder();
const DECIMAL = /^(0|[1-9][0-9]*)$/;
const U64_MAX = (1n << 64n) - 1n;
const U32_MAX = 0xffff_ffff;
const EMPTY_BYTES = new Uint8Array(0);
const ZERO32 = new Uint8Array(SHIELD_FIELD_BYTES);

function invalidShield(why: string): TrueOpenError {
  return new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SHIELD_INVALID', `shielded pool: ${why}`);
}

function parseU64(field: string, value: string | bigint): bigint {
  if (typeof value === 'bigint') {
    if (value < 0n || value > U64_MAX) throw invalidShield(`${field} out of uint64 range`);
    return value;
  }
  if (!DECIMAL.test(value)) {
    throw invalidShield(`${field} must be a canonical unsigned decimal integer, got ${JSON.stringify(value)}`);
  }
  const v = BigInt(value);
  if (v > U64_MAX) throw invalidShield(`${field} exceeds uint64 max`);
  return v;
}

/** circuit_version is a proto uint32 and 0 never names a circuit; refuse instead of wrapping. */
export function parseCircuitVersion(value: number): number {
  if (!Number.isInteger(value) || value < 1 || value > U32_MAX) {
    throw invalidShield(`circuit_version must be an integer in [1, ${U32_MAX}], got ${String(value)}`);
  }
  return value;
}

function parseChainId(value: string): Uint8Array {
  if (typeof value !== 'string' || value === '') throw invalidShield('chain_id must be non-empty');
  return enc.encode(value);
}

/** leaf_index must be in [0, 2^32): the circuit decomposes it with Num2Bits(32). */
function parseLeafIndex(field: string, value: bigint): bigint {
  if (typeof value !== 'bigint' || value < 0n || value >= SHIELD_MAX_LEAVES) {
    throw invalidShield(`${field} must be a bigint in [0, 2^32), got ${String(value)}`);
  }
  return value;
}

/**
 * Canonical atomic amount fitting in uint64. A field that must match one of
 * ShieldParamsV1.shield_denominations (which params.proto requires to be positive) can never
 * be "0", so `positive` refuses it locally.
 */
export function parseShieldAmount(field: string, value: string, positive = false): string {
  if (typeof value !== 'string') throw invalidShield(`${field} must be a decimal string`);
  const v = parseU64(field, value);
  if (positive && v === 0n) throw invalidShield(`${field} must be positive (it must match a shield denomination)`);
  return value;
}

function parseAddress20(field: string, value: string | Uint8Array): Uint8Array {
  if (value instanceof Uint8Array) {
    if (value.length !== 20) throw invalidShield(`${field} must be 20 bytes, got ${value.length}`);
    return value;
  }
  return canonicalAccountAddressBytes(field, value);
}

function parseBuilder20(value: string | Uint8Array): Uint8Array {
  if (value instanceof Uint8Array) {
    if (value.length !== 20) throw invalidShield(`initial_builder must be 20 bytes, got ${value.length}`);
    return value;
  }
  return canonicalOperatorAddressBytes('initial_builder', value);
}

function randomCanonicalScalarNonZero(): Uint8Array {
  while (true) {
    const buf = randomBytes(32);
    // Clear top 3 bits => uniform in [0, 2^253 - 1] < r with >= 253 bits entropy.
    buf[0] = buf[0]! & 0x1f;
    const v = bytesToCanonicalFr(buf);
    if (v > 0n && v < BN254_FR_MODULUS) {
      return new Uint8Array(buf);
    }
  }
}

/** Generates a fresh uniform CSPRNG spend secret sk in [1, 2^253 - 1] (never derived from a wallet signature). */
export function generateShieldSpendSecret(): Uint8Array {
  return randomCanonicalScalarNonZero();
}

/** Generates fresh independent note randomness rho in [1, 2^253 - 1]. */
export function generateNoteRandomness(): Uint8Array {
  return randomCanonicalScalarNonZero();
}

/** Shielded pool key bundle derived from sk. Sharing (pk, nk) grants read-only viewing access without enabling spends. */
export interface ShieldKeyMaterial {
  readonly sk: Uint8Array;
  readonly pk: Uint8Array;
  readonly nk: Uint8Array;
}

/** Computes pk = Poseidon2(DOMAIN_SPEND_PK, sk) and nk = Poseidon2(DOMAIN_NULLIFIER_KEY, sk). */
export function deriveShieldKeys(sk: Uint8Array): ShieldKeyMaterial {
  validateCanonicalFrBytes(sk);
  if (isZero32(sk)) throw invalidShield('spend secret sk must be nonzero');
  const pk = poseidonHashBytes(uint64ToFrBytes(DOMAIN_SPEND_PK), sk);
  const nk = poseidonHashBytes(uint64ToFrBytes(DOMAIN_NULLIFIER_KEY), sk);
  return { sk: new Uint8Array(sk), pk, nk };
}

/** Computes note_secret = Poseidon3(DOMAIN_NOTE_SECRET, pk, rho). */
export function deriveNoteSecret(pk: Uint8Array, rho: Uint8Array): Uint8Array {
  return poseidonHashBytes(uint64ToFrBytes(DOMAIN_NOTE_SECRET), pk, rho);
}

/** Computes owner_binding = Poseidon2(deposit_addr_fr, note_secret). */
export function deriveOwnerBinding(depositAddress: string | Uint8Array, noteSecret: Uint8Array): Uint8Array {
  const addr20 = parseAddress20('deposit_address', depositAddress);
  return poseidonHashBytes(addressToFrBytes(addr20), noteSecret);
}

/** Computes note_commitment = Poseidon3(amount, owner_binding, salt). Defaults salt to 0. */
export function deriveNoteCommitment(
  amount: string | bigint,
  ownerBinding: Uint8Array,
  salt: Uint8Array = ZERO32,
): Uint8Array {
  const amt = parseU64('amount', amount);
  return poseidonHashBytes(uint64ToFrBytes(amt), ownerBinding, salt);
}

/** Computes nullifier = Poseidon4(DOMAIN_NULLIFIER, nk, rho, leaf_index), with 0 <= leaf_index < 2^32. */
export function deriveNullifier(nk: Uint8Array, rho: Uint8Array, leafIndex: bigint): Uint8Array {
  const idx = parseLeafIndex('leaf_index', leafIndex);
  return poseidonHashBytes(uint64ToFrBytes(DOMAIN_NULLIFIER), nk, rho, uint64ToFrBytes(idx));
}

let cachedZeroHashes: readonly Uint8Array[] | undefined;

/** Returns depth-32 empty subtree hashes: zero[0] = 0, zero[d+1] = Poseidon2(zero[d], zero[d]). */
export function shieldZeroHashes(): readonly Uint8Array[] {
  if (cachedZeroHashes !== undefined) return cachedZeroHashes;
  const zeros: Uint8Array[] = [new Uint8Array(SHIELD_FIELD_BYTES)];
  for (let d = 0; d < SHIELD_MERKLE_DEPTH; d++) {
    zeros.push(poseidonHashBytes(zeros[d]!, zeros[d]!));
  }
  cachedZeroHashes = zeros;
  return zeros;
}

/** Merkle membership proof for a leaf in the depth-32 Poseidon tree. */
export interface ShieldMerkleProof {
  readonly leafIndex: bigint;
  readonly leafCount: bigint;
  readonly commitment: Uint8Array;
  readonly root: Uint8Array;
  readonly pathElements: readonly Uint8Array[];
}

export interface ExportMerkleSnapshotOptions {
  /**
   * When `true`, omits bulk historical nodes and exports only the `O(depth)` incremental
   * frontier (`filledSubtrees`) plus authentication paths for `pinnedLeafIndices`.
   * Defaults to `false` (exports all precomputed levels so historical/arbitrary leaf proofs work
   * while still reloading in `O(N)` memory copy with **zero** Poseidon hashes).
   */
  readonly compact?: boolean;
  /** Owned leaf indices whose authentication paths must remain provable in `compact` mode. */
  readonly pinnedLeafIndices?: readonly bigint[];
}

export interface ShieldMerklePinnedNode {
  readonly level: number;
  readonly index: string;
  readonly hash: string;
}

export interface ShieldMerkleTreeSnapshot {
  readonly schemaVersion: 1;
  readonly depth: number;
  /** Decimal uint64 string of `leafCount` (`next_leaf_index`). */
  readonly nextLeafIndex: string;
  /** Canonical `0x` + 64 lowercase hex of `root`. */
  readonly currentRoot: string;
  /**
   * 32 canonical `0x` + 64 lowercase hex incremental frontier hashes (`d = 0..31`),
   * matching on-chain `ShieldTreeState.filled_subtrees` (latest left subtree root at level `d`,
   * or `zero[d]` if none yet).
   */
  readonly filledSubtrees: readonly string[];
  readonly mode: 'full' | 'compact';
  /** Present in `'full'` mode: base64-packed 32-byte nodes per level `0..32`. */
  readonly packedLevelsBase64?: readonly string[];
  /** Present in `'compact'` mode: sparse completed nodes (frontier tail + pinned leaf siblings). */
  readonly pinnedNodes?: readonly ShieldMerklePinnedNode[];
}

/**
 * Deterministic depth-32 incremental Poseidon Merkle tree matching x/shield on chain.
 * Can be reconstructed incrementally from Query.Notes (see syncShieldMerkleTree), persisted and
 * reloaded instantaneously without rehashing via `exportSnapshot()` / `ShieldMerkleTree.fromSnapshot()`,
 * and queried for proofs against either the latest root or any historical prefix atLeafCount.
 *
 * Every completed subtree node is kept per level (or sparse frontier + pinned paths in compact mode),
 * so a proof costs O(depth) Poseidon hashes: only the right-edge nodes of a prefix tree are partially
 * filled (padded with zero[d]) and they are recomputed bottom-up; every other sibling is a stored
 * complete node or an empty-subtree hash.
 */
export class ShieldMerkleTree {
  /** levels[d][i] is the root of the complete subtree covering leaves [i * 2^d, (i + 1) * 2^d). */
  private readonly levels: Uint8Array[][] = Array.from({ length: SHIELD_MERKLE_DEPTH + 1 }, () => []);
  private sparseLevels: Map<number, Uint8Array>[] | undefined;
  private compactLeafCount = 0;
  private currentRoot: Uint8Array;

  constructor(initialLeaves?: readonly Uint8Array[]) {
    this.currentRoot = new Uint8Array(shieldZeroHashes()[SHIELD_MERKLE_DEPTH]!);
    if (initialLeaves !== undefined) {
      for (const leaf of initialLeaves) {
        this.insert(leaf);
      }
    }
  }

  private get totalLeavesNumber(): number {
    return this.sparseLevels !== undefined ? this.compactLeafCount : this.levels[0]!.length;
  }

  get isCompact(): boolean {
    return this.sparseLevels !== undefined;
  }

  get leafCount(): bigint {
    return BigInt(this.totalLeavesNumber);
  }

  get root(): Uint8Array {
    return new Uint8Array(this.currentRoot);
  }

  /**
   * Returns the 32-element incremental left frontier (`d = 0..31`) matching on-chain
   * `ShieldTreeState.filled_subtrees`.
   */
  get filledSubtrees(): readonly Uint8Array[] {
    const n = this.totalLeavesNumber;
    const zeros = shieldZeroHashes();
    const out: Uint8Array[] = [];
    for (let d = 0; d < SHIELD_MERKLE_DEPTH; d++) {
      const completed = Math.floor(n / 2 ** d);
      if (completed === 0) {
        out.push(new Uint8Array(zeros[d]!));
      } else {
        // In incremental Merkle trees, filled_subtrees[d] holds the latest left child (even index).
        const leftIdx = completed % 2 === 1 ? completed - 1 : completed >= 2 ? completed - 2 : 0;
        const stored = this.tryGetCompletedNode(d, leftIdx);
        out.push(new Uint8Array(stored ?? zeros[d]!));
      }
    }
    return out;
  }

  private tryGetCompletedNode(d: number, i: number): Uint8Array | undefined {
    if (this.sparseLevels !== undefined) {
      return this.sparseLevels[d]!.get(i);
    }
    return this.levels[d]![i];
  }

  private getCompletedNode(d: number, i: number): Uint8Array {
    const node = this.tryGetCompletedNode(d, i);
    if (node === undefined) {
      throw invalidShield(
        `compact Merkle tree snapshot does not retain unpinned historical node (level=${d}, index=${i})`,
      );
    }
    return node;
  }

  insert(commitment: Uint8Array): { readonly leafIndex: bigint; readonly root: Uint8Array } {
    validateCanonicalFrBytes(commitment);
    if (isZero32(commitment)) {
      throw invalidShield('zero commitment cannot be inserted into Merkle tree');
    }
    const currentCount = this.totalLeavesNumber;
    if (BigInt(currentCount) >= SHIELD_MAX_LEAVES) {
      throw invalidShield('Merkle tree is full (2^32 leaves)');
    }
    const leafIndex = currentCount;

    if (this.sparseLevels !== undefined) {
      this.compactLeafCount = currentCount + 1;
      this.sparseLevels[0]!.set(leafIndex, new Uint8Array(commitment));
      let idx = leafIndex;
      for (let d = 0; d < SHIELD_MERKLE_DEPTH && idx % 2 === 1; d++) {
        const left = this.getCompletedNode(d, idx - 1);
        const right = this.getCompletedNode(d, idx);
        this.sparseLevels[d + 1]!.set((idx - 1) / 2, poseidonHashBytes(left, right));
        idx = (idx - 1) / 2;
      }
      this.currentRoot = this.rightEdge(this.compactLeafCount)[SHIELD_MERKLE_DEPTH]!;
      return { leafIndex: BigInt(leafIndex), root: new Uint8Array(this.currentRoot) };
    }

    const leaves = this.levels[0]!;
    leaves.push(new Uint8Array(commitment));
    // Complete every subtree this leaf closes (amortised O(1) hashes per insert).
    let idx = leafIndex;
    for (let d = 0; d < SHIELD_MERKLE_DEPTH && idx % 2 === 1; d++) {
      const level = this.levels[d]!;
      this.levels[d + 1]!.push(poseidonHashBytes(level[idx - 1]!, level[idx]!));
      idx = (idx - 1) / 2;
    }
    this.currentRoot = this.rightEdge(leaves.length)[SHIELD_MERKLE_DEPTH]!;
    return { leafIndex: BigInt(leafIndex), root: new Uint8Array(this.currentRoot) };
  }

  /**
   * Membership proof for leafIndex against the current tree, or against the deterministic
   * prefix tree of the first atLeafCount leaves (leafIndex < atLeafCount <= leafCount), as
   * Query.MerkleProof's at_leaf_count does.
   */
  proof(leafIndex: bigint, atLeafCount?: bigint): ShieldMerkleProof {
    const total = this.totalLeavesNumber;
    const targetCount = atLeafCount ?? BigInt(total);
    if (typeof targetCount !== 'bigint' || targetCount <= 0n || targetCount > BigInt(total)) {
      throw invalidShield(`atLeafCount ${String(targetCount)} out of range [1, ${total}]`);
    }
    parseLeafIndex('leafIndex', leafIndex);
    if (leafIndex >= targetCount) {
      throw invalidShield(`leafIndex ${leafIndex.toString(10)} out of range for leafCount ${targetCount.toString(10)}`);
    }
    const n = Number(targetCount);
    const commitment = this.getCompletedNode(0, Number(leafIndex));
    const edge = this.rightEdge(n);
    const pathElements: Uint8Array[] = [];
    let idx = Number(leafIndex);
    for (let d = 0; d < SHIELD_MERKLE_DEPTH; d++) {
      const sibling = idx % 2 === 0 ? idx + 1 : idx - 1;
      pathElements.push(new Uint8Array(this.nodeAt(d, sibling, n, edge)));
      idx = Math.floor(idx / 2);
    }
    return {
      leafIndex,
      leafCount: targetCount,
      commitment: new Uint8Array(commitment),
      root: new Uint8Array(edge[SHIELD_MERKLE_DEPTH]!),
      pathElements,
    };
  }

  /**
   * Serializes local Merkle tree state into a portable JSON-safe snapshot (`full` precomputed
   * tree or `compact` frontier + pinned owned note paths) so wallet startup restores state
   * instantaneously without rehashing historical leaves from genesis.
   */
  exportSnapshot(options?: ExportMerkleSnapshotOptions): ShieldMerkleTreeSnapshot {
    const n = this.totalLeavesNumber;
    const compact = options?.compact ?? this.isCompact;
    const frontierHex = this.filledSubtrees.map((h) => hash32Text(h));

    if (!compact) {
      const packedLevelsBase64: string[] = [];
      for (let d = 0; d <= SHIELD_MERKLE_DEPTH; d++) {
        const level = this.levels[d]!;
        const buf = new Uint8Array(level.length * SHIELD_FIELD_BYTES);
        for (let i = 0; i < level.length; i++) {
          buf.set(level[i]!, i * SHIELD_FIELD_BYTES);
        }
        packedLevelsBase64.push(bytesToBase64(buf));
      }
      return {
        schemaVersion: 1,
        depth: SHIELD_MERKLE_DEPTH,
        nextLeafIndex: BigInt(n).toString(10),
        currentRoot: hash32Text(this.currentRoot),
        filledSubtrees: frontierHex,
        mode: 'full',
        packedLevelsBase64,
      };
    }

    const pinnedMap = new Map<string, ShieldMerklePinnedNode>();
    const addNode = (level: number, index: number) => {
      const key = `${level}:${index}`;
      if (pinnedMap.has(key)) return;
      const hash = this.getCompletedNode(level, index);
      pinnedMap.set(key, {
        level,
        index: String(index),
        hash: hash32Text(hash),
      });
    };

    // Always retain the latest completed node at every populated level (<= 33 nodes total):
    // guarantees O(depth) root verification, arbitrary future inserts, and partial-subtree resolution.
    for (let d = 0; d <= SHIELD_MERKLE_DEPTH; d++) {
      const completed = Math.floor(n / 2 ** d);
      if (completed >= 1) {
        addNode(d, completed - 1);
      }
    }

    // Retain authentication path siblings for every pinned owned leaf.
    for (const rawIdx of options?.pinnedLeafIndices ?? []) {
      parseLeafIndex('pinnedLeafIndex', rawIdx);
      if (rawIdx >= BigInt(n)) {
        throw invalidShield(`pinnedLeafIndex ${rawIdx.toString(10)} >= leafCount ${n}`);
      }
      let idx = Number(rawIdx);
      addNode(0, idx);
      for (let d = 0; d < SHIELD_MERKLE_DEPTH; d++) {
        const sib = idx % 2 === 0 ? idx + 1 : idx - 1;
        if ((sib + 1) * 2 ** d <= n) {
          addNode(d, sib);
        }
        idx = Math.floor(idx / 2);
      }
    }

    return {
      schemaVersion: 1,
      depth: SHIELD_MERKLE_DEPTH,
      nextLeafIndex: BigInt(n).toString(10),
      currentRoot: hash32Text(this.currentRoot),
      filledSubtrees: frontierHex,
      mode: 'compact',
      pinnedNodes: [...pinnedMap.values()],
    };
  }

  /**
   * Restores a `ShieldMerkleTree` from a snapshot produced by `exportSnapshot()` without
   * rehashing historical leaves, and cryptographically verifies the frontier matches `currentRoot`.
   */
  static fromSnapshot(snapshot: ShieldMerkleTreeSnapshot): ShieldMerkleTree {
    if (typeof snapshot !== 'object' || snapshot === null || snapshot.schemaVersion !== 1) {
      throw invalidShield(`unsupported tree snapshot schemaVersion: ${String((snapshot as { schemaVersion?: unknown })?.schemaVersion)}`);
    }
    if (snapshot.depth !== SHIELD_MERKLE_DEPTH) {
      throw invalidShield(`snapshot depth must be ${SHIELD_MERKLE_DEPTH}, got ${String(snapshot.depth)}`);
    }
    const nextLeafBig = parseU64('nextLeafIndex', snapshot.nextLeafIndex);
    if (nextLeafBig > SHIELD_MAX_LEAVES) {
      throw invalidShield('snapshot nextLeafIndex exceeds 2^32');
    }
    const n = Number(nextLeafBig);
    const expectedRoot = strictHash32('currentRoot', snapshot.currentRoot);
    validateCanonicalFrBytes(expectedRoot);

    if (!Array.isArray(snapshot.filledSubtrees) || snapshot.filledSubtrees.length !== SHIELD_MERKLE_DEPTH) {
      throw invalidShield(`snapshot filledSubtrees must have length ${SHIELD_MERKLE_DEPTH}`);
    }
    const frontier = snapshot.filledSubtrees.map((h, d) => {
      const b = strictHash32(`filledSubtrees[${d}]`, h);
      validateCanonicalFrBytes(b);
      return b;
    });

    const tree = new ShieldMerkleTree();

    if (snapshot.mode === 'full') {
      if (!Array.isArray(snapshot.packedLevelsBase64) || snapshot.packedLevelsBase64.length !== SHIELD_MERKLE_DEPTH + 1) {
        throw invalidShield(`full snapshot packedLevelsBase64 must have length ${SHIELD_MERKLE_DEPTH + 1}`);
      }
      for (let d = 0; d <= SHIELD_MERKLE_DEPTH; d++) {
        const expectedCount = Math.floor(n / 2 ** d);
        let rawBytes: Uint8Array;
        try {
          rawBytes = base64ToBytes(snapshot.packedLevelsBase64[d]!);
        } catch {
          throw invalidShield(`snapshot packedLevelsBase64[${d}] is not valid base64`);
        }
        if (rawBytes.length !== expectedCount * SHIELD_FIELD_BYTES) {
          throw invalidShield(
            `snapshot packedLevelsBase64[${d}] byte length ${rawBytes.length} != expected ${expectedCount * SHIELD_FIELD_BYTES}`,
          );
        }
        const levelArr = tree.levels[d]!;
        for (let i = 0; i < expectedCount; i++) {
          const slice = rawBytes.slice(i * SHIELD_FIELD_BYTES, (i + 1) * SHIELD_FIELD_BYTES);
          validateCanonicalFrBytes(slice);
          if (d === 0 && isZero32(slice)) {
            throw invalidShield(`snapshot leaf ${i} cannot be zero`);
          }
          levelArr.push(slice);
        }
      }
    } else if (snapshot.mode === 'compact') {
      tree.sparseLevels = Array.from({ length: SHIELD_MERKLE_DEPTH + 1 }, () => new Map<number, Uint8Array>());
      tree.compactLeafCount = n;
      // Seed odd-completed frontier slots from filledSubtrees.
      for (let d = 0; d < SHIELD_MERKLE_DEPTH; d++) {
        const completed = Math.floor(n / 2 ** d);
        if (completed % 2 === 1) {
          tree.sparseLevels[d]!.set(completed - 1, new Uint8Array(frontier[d]!));
        }
      }
      for (const entry of snapshot.pinnedNodes ?? []) {
        if (!Number.isInteger(entry.level) || entry.level < 0 || entry.level > SHIELD_MERKLE_DEPTH) {
          throw invalidShield(`snapshot pinnedNode level out of range: ${String(entry.level)}`);
        }
        const idxBig = parseU64('pinnedNode.index', entry.index);
        const completed = BigInt(Math.floor(n / 2 ** entry.level));
        if (idxBig >= completed) {
          throw invalidShield(`snapshot pinnedNode (level=${entry.level}, index=${entry.index}) exceeds completed count`);
        }
        const h = strictHash32('pinnedNode.hash', entry.hash);
        validateCanonicalFrBytes(h);
        if (entry.level === 0 && isZero32(h)) {
          throw invalidShield('snapshot pinned leaf cannot be zero');
        }
        tree.sparseLevels[entry.level]!.set(Number(idxBig), h);
      }
    } else {
      throw invalidShield(`unknown snapshot mode: ${String((snapshot as { mode?: unknown }).mode)}`);
    }

    const computedRoot =
      n === 0
        ? new Uint8Array(shieldZeroHashes()[SHIELD_MERKLE_DEPTH]!)
        : tree.rightEdge(n)[SHIELD_MERKLE_DEPTH]!;
    if (!bytesEqual(computedRoot, expectedRoot)) {
      throw invalidShield('snapshot currentRoot does not match reconstructed frontier root');
    }
    tree.currentRoot = new Uint8Array(expectedRoot);
    return tree;
  }

  /**
   * Node (d, i) of the prefix tree with n leaves: a stored complete subtree, an empty subtree,
   * or the single partially filled right-edge node of that level.
   */
  private nodeAt(d: number, i: number, n: number, edge: readonly (Uint8Array | undefined)[]): Uint8Array {
    const span = 2 ** d;
    if ((i + 1) * span <= n) return this.getCompletedNode(d, i);
    if (i * span >= n) return shieldZeroHashes()[d]!;
    return edge[d]!;
  }

  /**
   * Right-edge nodes of the prefix tree with n >= 1 leaves, bottom-up: edge[d] is node
   * (d, (n - 1) >> d) when that node is only partially filled, and edge[32] is always the root.
   */
  private rightEdge(n: number): (Uint8Array | undefined)[] {
    const edge: (Uint8Array | undefined)[] = new Array(SHIELD_MERKLE_DEPTH + 1);
    for (let d = 1; d <= SHIELD_MERKLE_DEPTH; d++) {
      const i = Math.floor((n - 1) / 2 ** d);
      if ((i + 1) * 2 ** d <= n) {
        edge[d] = this.getCompletedNode(d, i);
        continue;
      }
      edge[d] = poseidonHashBytes(this.nodeAt(d - 1, 2 * i, n, edge), this.nodeAt(d - 1, 2 * i + 1, n, edge));
    }
    return edge;
  }
}

/**
 * Verifies a depth-32 Poseidon Merkle proof against its root. Returns false (never throws) for
 * a malformed proof: a leafIndex outside [0, 2^32) or not below leafCount, a wrong path length,
 * or a commitment, root or path element that is not a canonical BN254 Fr scalar.
 */
export function verifyShieldMerkleProof(proof: ShieldMerkleProof): boolean {
  if (proof.pathElements.length !== SHIELD_MERKLE_DEPTH) return false;
  const idx0 = proof.leafIndex;
  if (typeof idx0 !== 'bigint' || idx0 < 0n || idx0 >= SHIELD_MAX_LEAVES) return false;
  if (typeof proof.leafCount !== 'bigint' || idx0 >= proof.leafCount || proof.leafCount > SHIELD_MAX_LEAVES) return false;
  if (!isCanonicalFrBytes(proof.root)) return false;
  try {
    let cur: Uint8Array = new Uint8Array(proof.commitment);
    let idx = idx0;
    for (let d = 0; d < SHIELD_MERKLE_DEPTH; d++) {
      const sib = proof.pathElements[d]!;
      cur = (idx & 1n) === 0n ? poseidonHashBytes(cur, sib) : poseidonHashBytes(sib, cur);
      idx >>= 1n;
    }
    return bytesEqual(cur, proof.root);
  } catch {
    return false;
  }
}

/** Digest and 253-bit Fr projection returned by every shield binding and refund-salt helper. */
export interface ShieldHashAndFr {
  readonly preimage: Uint8Array;
  readonly digest: Uint8Array;
  readonly fr253: Uint8Array;
}

function finalizeBinding(domain: string, fields: readonly Uint8Array[]): ShieldHashAndFr {
  const preimage = canonicalFrameBytes(enc.encode(domain), ...fields);
  const digest = sha256(preimage);
  return { preimage, digest, fr253: bytes32ToFr253(digest) };
}

export interface ShieldCreateSessionBindingInput {
  readonly schemaVersion?: number;
  readonly chainId: string;
  readonly circuitVersion: number;
  readonly relayerAddress: string | Uint8Array;
  readonly ownerPubkey: Uint8Array;
  readonly initialBuilder: string | Uint8Array;
  readonly sessionKey?: SessionKeyGrant;
  readonly refundOwnerBinding: Uint8Array;
  readonly initialDeposit: string | bigint;
  readonly adminReserve: string | bigint;
  readonly relayFee: string | bigint;
  readonly changeCommitment: Uint8Array;
  readonly changeEncryptedMemo?: Uint8Array;
  readonly refundEncryptedMemo?: Uint8Array;
}

export function shieldCreateSessionBindingV1(input: ShieldCreateSessionBindingInput): ShieldHashAndFr {
  const schemaVersion = input.schemaVersion ?? 1;
  if (schemaVersion !== 1) throw invalidShield(`schemaVersion must be 1, got ${schemaVersion}`);
  if (
    input.ownerPubkey.length !== 33 ||
    (input.ownerPubkey[0] !== 0x02 && input.ownerPubkey[0] !== 0x03)
  ) {
    throw invalidShield('owner_pubkey must be a 33-byte compressed secp256k1 public key');
  }
  validateCanonicalFrBytes(input.refundOwnerBinding);
  validateCanonicalFrBytes(input.changeCommitment);

  let hasSessionKey = false;
  let skAddr: Uint8Array = EMPTY_BYTES;
  let skExpiry = 0n;
  let skCap = 0n;
  if (input.sessionKey !== undefined) {
    validateGrant(input.sessionKey);
    hasSessionKey = true;
    skAddr = input.sessionKey.sessionKey;
    skExpiry = input.sessionKey.expiryHeight;
    skCap = parseU64('session_key.spend_cap', input.sessionKey.spendCap);
  }

  return finalizeBinding(SHIELD_CREATE_SESSION_BINDING_DOMAIN, [
    uint32BE(schemaVersion),
    parseChainId(input.chainId),
    uint32BE(parseCircuitVersion(input.circuitVersion)),
    parseAddress20('relayer_address', input.relayerAddress),
    input.ownerPubkey,
    parseBuilder20(input.initialBuilder),
    boolByte(hasSessionKey),
    skAddr,
    uint64BE(skExpiry),
    uint64BE(skCap),
    input.refundOwnerBinding,
    uint64BE(parseU64('initial_deposit', input.initialDeposit)),
    uint64BE(parseU64('admin_reserve', input.adminReserve)),
    uint64BE(parseU64('relay_fee', input.relayFee)),
    input.changeCommitment,
    input.changeEncryptedMemo ?? EMPTY_BYTES,
    input.refundEncryptedMemo ?? EMPTY_BYTES,
  ]);
}

export interface ShieldDepositSessionBindingInput {
  readonly schemaVersion?: number;
  readonly chainId: string;
  readonly circuitVersion: number;
  readonly relayerAddress: string | Uint8Array;
  readonly sessionId: string | Uint8Array;
  readonly refundOwnerBinding: Uint8Array;
  readonly depositAmount: string | bigint;
  readonly relayFee: string | bigint;
  readonly changeCommitment: Uint8Array;
  readonly changeEncryptedMemo?: Uint8Array;
}

export function shieldDepositSessionBindingV1(input: ShieldDepositSessionBindingInput): ShieldHashAndFr {
  const schemaVersion = input.schemaVersion ?? 1;
  if (schemaVersion !== 1) throw invalidShield(`schemaVersion must be 1, got ${schemaVersion}`);
  const sessionIdBytes =
    input.sessionId instanceof Uint8Array
      ? input.sessionId
      : strictHash32('session_id', input.sessionId);
  if (sessionIdBytes.length !== 32) throw invalidShield('session_id must be 32 bytes');
  validateCanonicalFrBytes(input.refundOwnerBinding);
  validateCanonicalFrBytes(input.changeCommitment);

  return finalizeBinding(SHIELD_DEPOSIT_SESSION_BINDING_DOMAIN, [
    uint32BE(schemaVersion),
    parseChainId(input.chainId),
    uint32BE(parseCircuitVersion(input.circuitVersion)),
    parseAddress20('relayer_address', input.relayerAddress),
    sessionIdBytes,
    input.refundOwnerBinding,
    uint64BE(parseU64('deposit_amount', input.depositAmount)),
    uint64BE(parseU64('relay_fee', input.relayFee)),
    input.changeCommitment,
    input.changeEncryptedMemo ?? EMPTY_BYTES,
  ]);
}

export interface ShieldMergeSplitBindingInput {
  readonly schemaVersion?: number;
  readonly chainId: string;
  readonly circuitVersion: number;
  readonly relayerAddress: string | Uint8Array;
  readonly outputCommitments: readonly Uint8Array[];
  readonly relayFee: string | bigint;
  readonly encryptedMemos?: readonly Uint8Array[];
}

export function shieldMergeSplitBindingV1(input: ShieldMergeSplitBindingInput): ShieldHashAndFr {
  const schemaVersion = input.schemaVersion ?? 1;
  if (schemaVersion !== 1) throw invalidShield(`schemaVersion must be 1, got ${schemaVersion}`);
  const memos = input.encryptedMemos ?? [];
  if (memos.length !== 0 && memos.length !== input.outputCommitments.length) {
    throw invalidShield('encrypted_memos must be empty or match output_commitments length');
  }
  let nonzeroOutputs = 0;
  input.outputCommitments.forEach((cm, i) => {
    validateCanonicalFrBytes(cm);
    if (!isZero32(cm)) nonzeroOutputs++;
    else if (memos.length !== 0 && memos[i]!.length !== 0) {
      throw invalidShield(`encrypted_memos[${i}] must be empty for an all-zero output commitment`);
    }
  });
  // At least one output commitment must be nonzero.
  if (nonzeroOutputs === 0) throw invalidShield('at least one output commitment must be nonzero');
  const cmFrame = canonicalFrameBytes(
    uint32BE(input.outputCommitments.length),
    ...input.outputCommitments,
  );
  const memoFrame = canonicalFrameBytes(
    uint32BE(memos.length),
    ...memos,
  );

  return finalizeBinding(SHIELD_MERGE_SPLIT_BINDING_DOMAIN, [
    uint32BE(schemaVersion),
    parseChainId(input.chainId),
    uint32BE(parseCircuitVersion(input.circuitVersion)),
    parseAddress20('relayer_address', input.relayerAddress),
    cmFrame,
    uint64BE(parseU64('relay_fee', input.relayFee)),
    memoFrame,
  ]);
}

export interface ShieldWithdrawBindingInput {
  readonly schemaVersion?: number;
  readonly chainId: string;
  readonly circuitVersion: number;
  readonly signerAddress: string | Uint8Array;
  readonly recipientAddress: string | Uint8Array;
  readonly withdrawAmount: string | bigint;
  readonly relayFee: string | bigint;
  readonly changeCommitment: Uint8Array;
  readonly changeEncryptedMemo?: Uint8Array;
}

export function shieldWithdrawBindingV1(input: ShieldWithdrawBindingInput): ShieldHashAndFr {
  const schemaVersion = input.schemaVersion ?? 1;
  if (schemaVersion !== 1) throw invalidShield(`schemaVersion must be 1, got ${schemaVersion}`);
  validateCanonicalFrBytes(input.changeCommitment);
  const signer = parseAddress20('signer_address', input.signerAddress);
  const recipient = parseAddress20('recipient_address', input.recipientAddress);
  const relayFee = parseU64('relay_fee', input.relayFee);
  // A withdrawal the recipient signs directly carries no relay fee.
  if (bytesEqual(signer, recipient) && relayFee !== 0n) {
    throw invalidShield('relay_fee must be 0 when signer_address equals recipient_address');
  }

  return finalizeBinding(SHIELD_WITHDRAW_BINDING_DOMAIN, [
    uint32BE(schemaVersion),
    parseChainId(input.chainId),
    uint32BE(parseCircuitVersion(input.circuitVersion)),
    signer,
    recipient,
    uint64BE(parseU64('withdraw_amount', input.withdrawAmount)),
    uint64BE(relayFee),
    input.changeCommitment,
    input.changeEncryptedMemo ?? EMPTY_BYTES,
  ]);
}

/** Derives per-payout refund salt from TRUEOPEN_SHIELD_REFUND_SALT_V1 over (chain_id, session_id, payout_seq >= 1). */
export function shieldRefundSaltV1(
  chainId: string,
  sessionId: string | Uint8Array,
  payoutSeq: bigint,
): ShieldHashAndFr {
  const sessionIdBytes =
    sessionId instanceof Uint8Array ? sessionId : strictHash32('session_id', sessionId);
  if (sessionIdBytes.length !== 32) throw invalidShield('session_id must be 32 bytes');
  if (payoutSeq < 1n || payoutSeq > U64_MAX) {
    throw invalidShield(`payout_seq must be in [1, uint64_max], got ${payoutSeq.toString(10)}`);
  }
  return finalizeBinding(SHIELD_REFUND_SALT_DOMAIN, [
    parseChainId(chainId),
    sessionIdBytes,
    uint64BE(payoutSeq),
  ]);
}
