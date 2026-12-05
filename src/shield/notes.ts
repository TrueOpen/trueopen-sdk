import { randomBytes } from '@noble/hashes/utils';
import { canonicalAccountAddressBytes, canonicalOperatorAddressBytes } from '../codec/address';
import { boolByte, canonicalFrameBytes, uint32BE, uint64BE } from '../codec/domain-hash';
import { sha256 } from '../codec/hash';
import { strictHash32 } from '../codec/hash32';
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
  frToBytes32,
  isZero32,
  poseidonHashBytes,
  uint64ToFrBytes,
  validateCanonicalFrBytes,
} from './poseidon';

export const SHIELD_MERKLE_DEPTH = 32;
export const SHIELD_PROOF_BYTES = 128;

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

/** Computes nullifier = Poseidon4(DOMAIN_NULLIFIER, nk, rho, leaf_index). */
export function deriveNullifier(nk: Uint8Array, rho: Uint8Array, leafIndex: bigint): Uint8Array {
  const idx = parseU64('leaf_index', leafIndex);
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

/**
 * Deterministic depth-32 incremental Poseidon Merkle tree matching x/shield on chain.
 * Can be reconstructed incrementally from Query.Notes and queried for proofs against
 * either the latest root or any historical prefix atLeafCount.
 */
export class ShieldMerkleTree {
  private readonly leaves: Uint8Array[] = [];
  private readonly filledSubtrees: Uint8Array[];
  private currentRoot: Uint8Array;

  constructor(initialLeaves?: readonly Uint8Array[]) {
    const zeros = shieldZeroHashes();
    this.filledSubtrees = zeros.slice(0, SHIELD_MERKLE_DEPTH).map((z) => new Uint8Array(z));
    this.currentRoot = new Uint8Array(zeros[SHIELD_MERKLE_DEPTH]!);
    if (initialLeaves !== undefined) {
      for (const leaf of initialLeaves) {
        this.insert(leaf);
      }
    }
  }

  get leafCount(): bigint {
    return BigInt(this.leaves.length);
  }

  get root(): Uint8Array {
    return new Uint8Array(this.currentRoot);
  }

  insert(commitment: Uint8Array): { readonly leafIndex: bigint; readonly root: Uint8Array } {
    validateCanonicalFrBytes(commitment);
    if (isZero32(commitment)) {
      throw invalidShield('zero commitment cannot be inserted into Merkle tree');
    }
    const zeros = shieldZeroHashes();
    const leafIndex = BigInt(this.leaves.length);
    this.leaves.push(new Uint8Array(commitment));

    let cur: Uint8Array = new Uint8Array(commitment);
    let curIdx = leafIndex;
    for (let d = 0; d < SHIELD_MERKLE_DEPTH; d++) {
      if ((curIdx & 1n) === 0n) {
        this.filledSubtrees[d] = new Uint8Array(cur);
        cur = poseidonHashBytes(cur, zeros[d]!);
      } else {
        cur = poseidonHashBytes(this.filledSubtrees[d]!, cur);
      }
      curIdx >>= 1n;
    }
    this.currentRoot = cur;
    return { leafIndex, root: new Uint8Array(cur) };
  }

  proof(leafIndex: bigint, atLeafCount?: bigint): ShieldMerkleProof {
    const targetCount = atLeafCount ?? BigInt(this.leaves.length);
    if (targetCount <= 0n || targetCount > BigInt(this.leaves.length)) {
      throw invalidShield(`atLeafCount ${targetCount.toString(10)} out of range [1, ${this.leaves.length}]`);
    }
    if (leafIndex < 0n || leafIndex >= targetCount) {
      throw invalidShield(`leafIndex ${leafIndex.toString(10)} out of range for leafCount ${targetCount.toString(10)}`);
    }
    const zeros = shieldZeroHashes();
    let level: Uint8Array[] = this.leaves.slice(0, Number(targetCount));
    const commitment = new Uint8Array(level[Number(leafIndex)]!);
    const pathElements: Uint8Array[] = [];
    let curIdx = leafIndex;

    for (let d = 0; d < SHIELD_MERKLE_DEPTH; d++) {
      const sibIdx = curIdx ^ 1n;
      pathElements.push(
        sibIdx < BigInt(level.length) ? new Uint8Array(level[Number(sibIdx)]!) : new Uint8Array(zeros[d]!),
      );
      const nextLen = Math.ceil(level.length / 2);
      const nextLevel = new Array<Uint8Array>(nextLen);
      for (let i = 0; i < nextLen; i++) {
        const left = level[2 * i]!;
        const right = 2 * i + 1 < level.length ? level[2 * i + 1]! : zeros[d]!;
        nextLevel[i] = poseidonHashBytes(left, right);
      }
      level = nextLevel;
      curIdx >>= 1n;
    }
    return {
      leafIndex,
      leafCount: targetCount,
      commitment,
      root: level[0]!,
      pathElements,
    };
  }
}

/** Verifies a depth-32 Poseidon Merkle proof against an expected root. */
export function verifyShieldMerkleProof(proof: ShieldMerkleProof): boolean {
  if (proof.pathElements.length !== SHIELD_MERKLE_DEPTH) return false;
  let cur: Uint8Array = new Uint8Array(proof.commitment);
  let idx = proof.leafIndex;
  for (let d = 0; d < SHIELD_MERKLE_DEPTH; d++) {
    const sib = proof.pathElements[d]!;
    cur = (idx & 1n) === 0n ? poseidonHashBytes(cur, sib) : poseidonHashBytes(sib, cur);
    idx >>= 1n;
  }
  return bytesEqual(cur, proof.root);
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
  if (input.ownerPubkey.length !== 33) throw invalidShield('owner_pubkey must be 33 bytes');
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
    enc.encode(input.chainId),
    uint32BE(input.circuitVersion),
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
    enc.encode(input.chainId),
    uint32BE(input.circuitVersion),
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
  for (const cm of input.outputCommitments) {
    validateCanonicalFrBytes(cm);
  }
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
    enc.encode(input.chainId),
    uint32BE(input.circuitVersion),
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

  return finalizeBinding(SHIELD_WITHDRAW_BINDING_DOMAIN, [
    uint32BE(schemaVersion),
    enc.encode(input.chainId),
    uint32BE(input.circuitVersion),
    parseAddress20('signer_address', input.signerAddress),
    parseAddress20('recipient_address', input.recipientAddress),
    uint64BE(parseU64('withdraw_amount', input.withdrawAmount)),
    uint64BE(parseU64('relay_fee', input.relayFee)),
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
    enc.encode(chainId),
    sessionIdBytes,
    uint64BE(payoutSeq),
  ]);
}
