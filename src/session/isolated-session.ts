import { secp256k1 } from '@noble/curves/secp256k1';
import { ACCOUNT_ADDRESS_PREFIX, canonicalAccountAddressBytes, canonicalOperatorAddressBytes } from '../codec/address';
import { boolByte, canonicalFrameBytes, uint32BE, uint64BE } from '../codec/domain-hash';
import { sha256 } from '../codec/hash';
import { TrueOpenError } from '../errors/errors';
import { ethAddressBytes, ethSecp256k1Address } from '../signer/eth-secp256k1';
import type { SessionKeyGrant } from '../transport/task-msgs';
import { validateGrant } from '../transport/task-msgs';
import { nonzeroCanonicalFrHash32 } from '../shield/poseidon';

/**
 * Isolated session owner key generation and owner-possession proof helpers.
 *
 * An isolated session separates funding and refund destination from a fresh one-time
 * secp256k1 session owner account. Before the chain admits MsgCreateIsolatedSession,
 * the one-time owner key signs TRUEOPEN_ISOLATED_SESSION_OWNER_PROOF_V1 over the
 * chain id, derived owner address, funder, refund target, initial builder, initial
 * deposit, admin reserve, and optional session_key grant.
 */

export const ISOLATED_SESSION_OWNER_PROOF_DOMAIN = 'TRUEOPEN_ISOLATED_SESSION_OWNER_PROOF_V1';
export const ISOLATED_SESSION_OWNER_PROOF_SCHEMA_VERSION = 1;

/** Numeric wire enum values for task.v1.SessionFunderKindV1. */
export const SESSION_FUNDER_KIND_NUM = {
  ACCOUNT: 1,
  SHIELD_POOL: 2,
} as const;

/** Numeric wire enum values for task.v1.SessionRefundKindV1. */
export const SESSION_REFUND_KIND_NUM = {
  ACCOUNT: 1,
  SHIELD_NOTE: 2,
} as const;

/** Funding source of an isolated session (task.v1.SessionFunderV1). */
export type SessionFunder =
  | { readonly kind: 'ACCOUNT'; readonly accountAddress: string }
  | { readonly kind: 'SHIELD_POOL' };

/** Immutable refund destination of an isolated session (task.v1.SessionRefundTargetV1). */
export type SessionRefundTarget =
  | { readonly kind: 'ACCOUNT'; readonly accountAddress: string }
  | {
      readonly kind: 'SHIELD_NOTE';
      /**
       * Hash32 text (`0x` + 64 lowercase hex). For a shield-funded session it carries the
       * refund_owner_binding (contract §4.4) that refund notes are committed to, so it must be a
       * nonzero canonical BN254 Fr scalar (< r); zero and values >= r are refused before signing.
       */
      readonly noteCommitment: string;
    };

/** One-time owner key pair for an isolated session. */
export interface IsolatedOwnerKeyMaterial {
  /** 32-byte secp256k1 private key; caller persists it while the session is active. */
  readonly privateKey: Uint8Array;
  /** 33-byte compressed secp256k1 public key. */
  readonly compressedPublicKey: Uint8Array;
  /** 20-byte EVM-style address derived as keccak256(uncompressed_XY)[12:]. */
  readonly addressBytes: Uint8Array;
  /** Canonical lowercase Bech32 account address (`trueopen1...`). */
  readonly address: string;
}

/** Input fields bound by TRUEOPEN_ISOLATED_SESSION_OWNER_PROOF_V1. */
export interface IsolatedSessionOwnerProofInput {
  /** Defaults to 1. */
  readonly schemaVersion?: number;
  /** Cosmos chain ID string (non-empty). */
  readonly chainId: string;
  /** 33-byte compressed secp256k1 public key of the one-time owner. */
  readonly ownerPubkey: Uint8Array;
  readonly funder: SessionFunder;
  readonly refundTarget: SessionRefundTarget;
  /** Canonical Bech32 address of the initial dispatching Builder. */
  readonly initialBuilder: string;
  /** Canonical unsigned decimal atomic units fitting in uint64. */
  readonly initialDeposit: string;
  /** Canonical unsigned decimal atomic units fitting in uint64. */
  readonly adminReserve: string;
  /** Optional registered session key grant bound at session creation. */
  readonly sessionKey?: SessionKeyGrant;
}

/** Signed owner-possession proof ready to attach to MsgCreateIsolatedSession. */
export interface SignedIsolatedSessionOwnerProof {
  /** 33-byte compressed secp256k1 public key. */
  readonly ownerPubkey: Uint8Array;
  /** Canonical Bech32 account address derived from ownerPubkey. */
  readonly ownerAddress: string;
  /** 32-byte H_FIELDS_V1 signing digest. */
  readonly digest: Uint8Array;
  /** 64-byte strict low-S compact secp256k1 ECDSA signature (R || S). */
  readonly signature: Uint8Array;
}

const enc = new TextEncoder();
const DECIMAL = /^(0|[1-9][0-9]*)$/;
const U64_MAX = (1n << 64n) - 1n;
const EMPTY_BYTES = new Uint8Array(0);
const HALF_CURVE_ORDER = secp256k1.CURVE.n >> 1n;

function invalid(why: string): TrueOpenError {
  return new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_ISOLATED_SESSION_INVALID', `isolated session: ${why}`);
}

export function parseU64Decimal(field: string, value: string): bigint {
  if (typeof value !== 'string' || !DECIMAL.test(value)) {
    throw invalid(`${field} must be a canonical unsigned decimal integer, got ${JSON.stringify(value)}`);
  }
  const n = BigInt(value);
  if (n > U64_MAX) {
    throw invalid(`${field} exceeds uint64 max (${U64_MAX}), got ${value}`);
  }
  return n;
}

/** Validates a 33-byte compressed secp256k1 public key and derives its address. */
export function deriveIsolatedOwnerAddress(
  compressedPubKey: Uint8Array,
): { readonly addressBytes: Uint8Array; readonly address: string } {
  if (!(compressedPubKey instanceof Uint8Array) || compressedPubKey.length !== 33) {
    throw invalid(`owner_pubkey must be a 33-byte compressed secp256k1 point, got ${compressedPubKey instanceof Uint8Array ? compressedPubKey.length : typeof compressedPubKey}`);
  }
  if (compressedPubKey[0] !== 0x02 && compressedPubKey[0] !== 0x03) {
    throw invalid('owner_pubkey must be compressed (prefix 0x02 or 0x03)');
  }
  let canonical: Uint8Array;
  try {
    canonical = secp256k1.ProjectivePoint.fromHex(compressedPubKey).toRawBytes(true);
  } catch {
    throw invalid('owner_pubkey is not a valid secp256k1 curve point');
  }
  const addressBytes = ethAddressBytes(canonical);
  const address = ethSecp256k1Address(canonical, ACCOUNT_ADDRESS_PREFIX);
  return { addressBytes, address };
}

/** Generates a fresh one-time isolated session owner key pair from a CSPRNG. */
export function generateIsolatedOwnerKey(): IsolatedOwnerKeyMaterial {
  return isolatedOwnerKeyFromPrivateKey(secp256k1.utils.randomPrivateKey());
}

/** Loads an isolated session owner key pair from a 32-byte private key. */
export function isolatedOwnerKeyFromPrivateKey(privateKey: Uint8Array): IsolatedOwnerKeyMaterial {
  if (!(privateKey instanceof Uint8Array) || privateKey.length !== 32) {
    throw invalid(`owner private key must be 32 bytes, got ${privateKey instanceof Uint8Array ? privateKey.length : typeof privateKey}`);
  }
  if (!secp256k1.utils.isValidPrivateKey(privateKey)) {
    throw invalid('owner private key is zero or not below the secp256k1 curve order');
  }
  const key = Uint8Array.from(privateKey);
  const compressedPublicKey = secp256k1.getPublicKey(key, true);
  const { addressBytes, address } = deriveIsolatedOwnerAddress(compressedPublicKey);
  return { privateKey: key, compressedPublicKey, addressBytes, address };
}

/** Validates a SessionFunder and returns its wire kind enum and raw account bytes. */
export function validateSessionFunder(funder: SessionFunder): { readonly kindNum: number; readonly accountBytes: Uint8Array } {
  if (funder.kind === 'ACCOUNT') {
    return {
      kindNum: SESSION_FUNDER_KIND_NUM.ACCOUNT,
      accountBytes: canonicalAccountAddressBytes('funder.account_address', funder.accountAddress),
    };
  }
  if (funder.kind === 'SHIELD_POOL') {
    return { kindNum: SESSION_FUNDER_KIND_NUM.SHIELD_POOL, accountBytes: EMPTY_BYTES };
  }
  throw invalid(`unsupported funder kind ${JSON.stringify((funder as { kind?: unknown }).kind)}`);
}

/** Validates a SessionRefundTarget and returns its wire kind enum and raw destination bytes. */
export function validateSessionRefundTarget(
  target: SessionRefundTarget,
): { readonly kindNum: number; readonly destinationBytes: Uint8Array } {
  if (target.kind === 'ACCOUNT') {
    return {
      kindNum: SESSION_REFUND_KIND_NUM.ACCOUNT,
      destinationBytes: canonicalAccountAddressBytes('refund_target.account_address', target.accountAddress),
    };
  }
  if (target.kind === 'SHIELD_NOTE') {
    return {
      kindNum: SESSION_REFUND_KIND_NUM.SHIELD_NOTE,
      destinationBytes: nonzeroCanonicalFrHash32('refund_target.note_commitment', target.noteCommitment),
    };
  }
  throw invalid(`unsupported refund_target kind ${JSON.stringify((target as { kind?: unknown }).kind)}`);
}

/**
 * Builds the canonical H_FIELDS_V1 preimage for TRUEOPEN_ISOLATED_SESSION_OWNER_PROOF_V1.
 */
export function isolatedSessionOwnerProofPreimage(input: IsolatedSessionOwnerProofInput): Uint8Array {
  const schemaVersion = input.schemaVersion ?? ISOLATED_SESSION_OWNER_PROOF_SCHEMA_VERSION;
  if (schemaVersion !== ISOLATED_SESSION_OWNER_PROOF_SCHEMA_VERSION) {
    throw invalid(`schema_version must be ${ISOLATED_SESSION_OWNER_PROOF_SCHEMA_VERSION}, got ${schemaVersion}`);
  }
  if (typeof input.chainId !== 'string' || input.chainId === '') {
    throw invalid('chain_id must be non-empty');
  }
  const { addressBytes: ownerAddressBytes } = deriveIsolatedOwnerAddress(input.ownerPubkey);
  const { kindNum: funderKind, accountBytes: funderAccountBytes } = validateSessionFunder(input.funder);
  const { kindNum: refundKind, destinationBytes: refundTargetBytes } = validateSessionRefundTarget(input.refundTarget);
  const initialBuilderBytes = canonicalOperatorAddressBytes('initial_builder', input.initialBuilder);
  // domains.json: initial_builder is a 20-byte canonical address (the node refuses any other length).
  if (initialBuilderBytes.length !== 20) throw invalid(`initial_builder must be a 20-byte address, got ${initialBuilderBytes.length} bytes`);
  const initialDeposit = parseU64Decimal('initial_deposit', input.initialDeposit);
  const adminReserve = parseU64Decimal('admin_reserve', input.adminReserve);

  let hasSessionKey = false;
  let sessionKeyAddress: Uint8Array = EMPTY_BYTES;
  let sessionKeyExpiryHeight = 0n;
  let sessionKeySpendCap = 0n;
  if (input.sessionKey !== undefined) {
    validateGrant(input.sessionKey);
    hasSessionKey = true;
    sessionKeyAddress = input.sessionKey.sessionKey;
    sessionKeyExpiryHeight = input.sessionKey.expiryHeight;
    sessionKeySpendCap = parseU64Decimal('session_key.spend_cap', input.sessionKey.spendCap);
  }

  return canonicalFrameBytes(
    enc.encode(ISOLATED_SESSION_OWNER_PROOF_DOMAIN),
    uint32BE(schemaVersion),
    enc.encode(input.chainId),
    input.ownerPubkey,
    ownerAddressBytes,
    uint32BE(funderKind),
    funderAccountBytes,
    uint32BE(refundKind),
    refundTargetBytes,
    initialBuilderBytes,
    uint64BE(initialDeposit),
    uint64BE(adminReserve),
    boolByte(hasSessionKey),
    sessionKeyAddress,
    uint64BE(sessionKeyExpiryHeight),
    uint64BE(sessionKeySpendCap),
  );
}

/** Computes the 32-byte SHA-256 digest of TRUEOPEN_ISOLATED_SESSION_OWNER_PROOF_V1. */
export function isolatedSessionOwnerProofDigest(input: IsolatedSessionOwnerProofInput): Uint8Array {
  return sha256(isolatedSessionOwnerProofPreimage(input));
}

/** Signs the owner possession proof with the one-time owner private key (strict low-S compact 64 bytes). */
export function signIsolatedSessionOwnerProof(
  ownerPrivateKey: Uint8Array,
  input: Omit<IsolatedSessionOwnerProofInput, 'ownerPubkey'>,
): SignedIsolatedSessionOwnerProof {
  const material = isolatedOwnerKeyFromPrivateKey(ownerPrivateKey);
  const digest = isolatedSessionOwnerProofDigest({
    ...input,
    ownerPubkey: material.compressedPublicKey,
  });
  const sig = secp256k1.sign(digest, material.privateKey, { lowS: true, prehash: false });
  return {
    ownerPubkey: material.compressedPublicKey,
    ownerAddress: material.address,
    digest,
    signature: sig.toCompactRawBytes(),
  };
}

/** Verifies a 64-byte strict low-S compact secp256k1 owner possession proof signature. */
export function verifyIsolatedSessionOwnerProof(
  input: IsolatedSessionOwnerProofInput,
  signature: Uint8Array,
): boolean {
  if (!(signature instanceof Uint8Array) || signature.length !== 64) return false;
  let digest: Uint8Array;
  try {
    digest = isolatedSessionOwnerProofDigest(input);
  } catch {
    return false;
  }
  let parsed: ReturnType<typeof secp256k1.Signature.fromCompact>;
  try {
    parsed = secp256k1.Signature.fromCompact(signature);
  } catch {
    return false;
  }
  if (parsed.r <= 0n || parsed.s <= 0n || parsed.s > HALF_CURVE_ORDER) return false;
  // Read as compact, the same reading as the low-S check above and the chain's strict check.
  return secp256k1.verify(signature, digest, input.ownerPubkey, { lowS: true, prehash: false, format: 'compact' });
}
