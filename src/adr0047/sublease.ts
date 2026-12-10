import { secp256k1 } from '@noble/curves/secp256k1';
import { canonicalAccountAddressBytes } from '../codec/address';
import { canonicalFrameBytes, canonicalHashBytes, uint64BE } from '../codec/domain-hash';
import { TrueOpenError } from '../errors/errors';
import type { Secp256k1DigestSigner } from '../signer/secp256k1';

const enc = new TextEncoder();
const MAX_UINT64 = 0xffff_ffff_ffff_ffffn;

/** Domain separator matching Go `dispatch.DomainSubLeaseCertV1`. */
export const DOMAIN_SUBLEASE_CERT_V1 = 'TRUEOPEN_SUBLEASE_CERT_V1' as const;

/** Rolling 2-Epoch (120s) maximum SubLeaseCert span matching Go `dispatch.SubLeaseRollingEpochSpan`. */
export const SUBLEASE_ROLLING_EPOCH_SPAN = 2n;

/** Rolling SubLeaseCert nominal validity window in seconds (2 * 60s epochs = 120s). */
export const SUBLEASE_ROLLING_WINDOW_SECONDS = 120 as const;

/** 30-block (~20s) DRAINING freeze window on session takeover matching Go `dispatch.SubLeaseDrainingBlocks`. */
export const SUBLEASE_DRAINING_BLOCKS = 30n;

export interface SubLeaseCertFields {
  readonly chainId: string;
  /** 32-byte raw session ID or 64-char hex (with or without `0x` prefix). */
  readonly sessionId: Uint8Array | string;
  /** Canonical lowercase Bech32 `trueopen1...` Regional Edge Nexus operator address. */
  readonly nexusOperator: string;
  readonly epochStart: bigint | number;
  readonly epochEnd: bigint | number;
  readonly subLeaseSeq: bigint | number;
  readonly maxCapMicro: bigint | number;
}

export interface SubLeaseCert {
  readonly chainId: string;
  readonly sessionId: Uint8Array;
  readonly nexusOperator: string;
  readonly epochStart: bigint;
  readonly epochEnd: bigint;
  readonly subLeaseSeq: bigint;
  readonly maxCapMicro: bigint;
}

export interface SignedSubLeaseCert extends SubLeaseCert {
  /** 64-byte compact low-S secp256k1 ECDSA signature (`R || S`) over `subLeaseCertDigest`. */
  readonly sessionSig: Uint8Array;
}

function toUint64(field: string, value: bigint | number): bigint {
  let v: bigint;
  if (typeof value === 'bigint') {
    v = value;
  } else if (typeof value === 'number' && Number.isInteger(value) && value >= 0) {
    v = BigInt(value);
  } else {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SUBLEASE_INVALID', `${field} must be a non-negative integer`);
  }
  if (v < 0n || v > MAX_UINT64) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SUBLEASE_INVALID', `${field} is outside uint64 range`);
  }
  return v;
}

function normalizeHash32Bytes(field: string, value: Uint8Array | string): Uint8Array {
  if (value instanceof Uint8Array) {
    if (value.length !== 32) {
      throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SUBLEASE_INVALID', `${field} must be 32 bytes, got ${value.length}`);
    }
    return new Uint8Array(value);
  }
  const clean = value.startsWith('0x') || value.startsWith('0X') ? value.slice(2) : value;
  if (!/^[0-9a-fA-F]{64}$/.test(clean)) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SUBLEASE_INVALID', `${field} must be a 32-byte hex string`);
  }
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Validates and normalizes a 2-Epoch (120s) rolling `SubLeaseCert` matching Go `dispatch.SubLeaseCert`.
 */
export function buildSubLeaseCert(fields: SubLeaseCertFields): SubLeaseCert {
  if (typeof fields.chainId !== 'string' || fields.chainId.length === 0) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SUBLEASE_INVALID', 'sublease chainId is required');
  }
  const sessionId = normalizeHash32Bytes('sessionId', fields.sessionId);
  // Validates canonical lowercase `trueopen1...` decoding to 20 bytes (matching Go `dispatch.AddressBytes`).
  canonicalAccountAddressBytes('nexusOperator', fields.nexusOperator);

  const epochStart = toUint64('epochStart', fields.epochStart);
  const epochEnd = toUint64('epochEnd', fields.epochEnd);
  const subLeaseSeq = toUint64('subLeaseSeq', fields.subLeaseSeq);
  const maxCapMicro = toUint64('maxCapMicro', fields.maxCapMicro);

  if (maxCapMicro === 0n) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SUBLEASE_INVALID', 'sublease maxCapMicro must be > 0');
  }
  if (subLeaseSeq === 0n) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SUBLEASE_INVALID', 'sublease subLeaseSeq must be > 0');
  }
  if (epochEnd < epochStart) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SUBLEASE_INVALID', 'sublease epochEnd must be >= epochStart');
  }
  if (epochEnd - epochStart > SUBLEASE_ROLLING_EPOCH_SPAN) {
    throw new TrueOpenError(
      'SDK_LOCAL',
      'SDK_LOCAL_SUBLEASE_INVALID',
      `sublease span ${epochEnd - epochStart} exceeds ${SUBLEASE_ROLLING_EPOCH_SPAN}-epoch (120s) rolling cap`,
    );
  }

  return {
    chainId: fields.chainId,
    sessionId,
    nexusOperator: fields.nexusOperator,
    epochStart,
    epochEnd,
    subLeaseSeq,
    maxCapMicro,
  };
}

/**
 * Convenience builder for a rolling 2-Epoch (120s) `SubLeaseCert` anchored at `currentEpoch`
 * (`epochStart = currentEpoch`, `epochEnd = currentEpoch + 2`).
 */
export function buildRolling120sSubLeaseCert(params: {
  readonly chainId: string;
  readonly sessionId: Uint8Array | string;
  readonly nexusOperator: string;
  readonly currentEpoch: bigint | number;
  readonly subLeaseSeq: bigint | number;
  readonly maxCapMicro: bigint | number;
}): SubLeaseCert {
  const start = toUint64('currentEpoch', params.currentEpoch);
  if (start > MAX_UINT64 - SUBLEASE_ROLLING_EPOCH_SPAN) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SUBLEASE_INVALID', 'currentEpoch overflows rolling 2-epoch window');
  }
  return buildSubLeaseCert({
    chainId: params.chainId,
    sessionId: params.sessionId,
    nexusOperator: params.nexusOperator,
    epochStart: start,
    epochEnd: start + SUBLEASE_ROLLING_EPOCH_SPAN,
    subLeaseSeq: params.subLeaseSeq,
    maxCapMicro: params.maxCapMicro,
  });
}

/**
 * Returns the exact `FieldFrame` preimage bytes hashed by `subLeaseCertDigest`,
 * matching Go `dispatch.HashFields(DomainSubLeaseCertV1, ...)` byte-for-byte.
 */
export function subLeaseCertFrameBytes(fields: SubLeaseCertFields): Uint8Array {
  const cert = buildSubLeaseCert(fields);
  const nexusRaw20 = canonicalAccountAddressBytes('nexusOperator', cert.nexusOperator);
  return canonicalFrameBytes(
    enc.encode(DOMAIN_SUBLEASE_CERT_V1),
    enc.encode(cert.chainId),
    cert.sessionId,
    nexusRaw20,
    uint64BE(cert.epochStart),
    uint64BE(cert.epochEnd),
    uint64BE(cert.subLeaseSeq),
    uint64BE(cert.maxCapMicro),
  );
}

/**
 * Computes the 32-byte domain-separated `FieldFrame` SHA-256 digest of a `SubLeaseCert`,
 * matching Go `dispatch.SubLeaseCert.Digest()` byte-for-byte.
 */
export function subLeaseCertDigest(fields: SubLeaseCertFields): Uint8Array {
  const cert = buildSubLeaseCert(fields);
  const nexusRaw20 = canonicalAccountAddressBytes('nexusOperator', cert.nexusOperator);
  return canonicalHashBytes(
    enc.encode(DOMAIN_SUBLEASE_CERT_V1),
    enc.encode(cert.chainId),
    cert.sessionId,
    nexusRaw20,
    uint64BE(cert.epochStart),
    uint64BE(cert.epochEnd),
    uint64BE(cert.subLeaseSeq),
    uint64BE(cert.maxCapMicro),
  );
}

/**
 * Signs an already-derived 32-byte digest with `secp256k1` RFC6979 deterministic
 * compact low-S `64B` (`R || S`), matching Go `dispatch.SignDigest(priv, digest)`.
 */
export function signSecp256k1DigestCompact64(digest: Uint8Array, privKey: Uint8Array): Uint8Array {
  if (!(digest instanceof Uint8Array) || digest.length !== 32) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_BAD_DIGEST_LEN', `digest must be 32 bytes, got ${digest?.length ?? 0}`);
  }
  if (!(privKey instanceof Uint8Array) || privKey.length !== 32) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_BAD_PRIVKEY_LEN', `secp256k1 private key must be 32 bytes, got ${privKey?.length ?? 0}`);
  }
  return secp256k1.sign(digest, privKey, { lowS: true }).toCompactRawBytes();
}

/**
 * Strictly verifies a 64-byte compact low-S `secp256k1` signature directly over a 32-byte digest
 * against a 33-byte compressed `secp256k1` public key (`0x02` or `0x03`), matching Go
 * `dispatch.VerifyDigestSignature(pubCompressed, digest, sig)` (rejects high-S, 65B sigs, and uncompressed pubkeys).
 */
export function verifySecp256k1DigestCompact64(
  digest: Uint8Array,
  sig64: Uint8Array,
  compressedPubKey33: Uint8Array,
): boolean {
  if (!(digest instanceof Uint8Array) || digest.length !== 32) return false;
  if (!(sig64 instanceof Uint8Array) || sig64.length !== 64) return false;
  if (
    !(compressedPubKey33 instanceof Uint8Array) ||
    compressedPubKey33.length !== 33 ||
    (compressedPubKey33[0] !== 0x02 && compressedPubKey33[0] !== 0x03)
  ) {
    return false;
  }
  try {
    return secp256k1.verify(sig64, digest, compressedPubKey33, { lowS: true });
  } catch {
    return false;
  }
}

/**
 * Signs a `SubLeaseCert` with either a raw 32-byte `secp256k1` private key or an async/sync
 * `Secp256k1DigestSigner` (supporting both `:3110` custodial session keys and `x/shield` privacy
 * isolated session keys).
 */
export async function signSubLeaseCert(
  fields: SubLeaseCertFields,
  signerOrPrivKey: Uint8Array | Secp256k1DigestSigner,
): Promise<SignedSubLeaseCert> {
  const cert = buildSubLeaseCert(fields);
  const digest = subLeaseCertDigest(cert);
  const rawSig =
    signerOrPrivKey instanceof Uint8Array
      ? signSecp256k1DigestCompact64(digest, signerOrPrivKey)
      : await signerOrPrivKey(digest);
  const sig64 = rawSig.length === 65 ? rawSig.subarray(0, 64) : new Uint8Array(rawSig);
  if (sig64.length !== 64) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SUBLEASE_INVALID', `sublease signature must be 64 bytes, got ${rawSig.length}`);
  }
  return {
    ...cert,
    sessionSig: sig64,
  };
}

/**
 * Synchronously signs a `SubLeaseCert` using a raw 32-byte `secp256k1` private key.
 */
export function signSubLeaseCertSync(fields: SubLeaseCertFields, privKey32: Uint8Array): SignedSubLeaseCert {
  const cert = buildSubLeaseCert(fields);
  const digest = subLeaseCertDigest(cert);
  const sessionSig = signSecp256k1DigestCompact64(digest, privKey32);
  return {
    ...cert,
    sessionSig,
  };
}

/**
 * Verifies a `SignedSubLeaseCert` against a 33-byte compressed `secp256k1` session public key.
 */
export function verifySubLeaseCert(cert: SignedSubLeaseCert, sessionCompressedPubKey33: Uint8Array): boolean {
  try {
    const digest = subLeaseCertDigest(cert);
    return verifySecp256k1DigestCompact64(digest, cert.sessionSig, sessionCompressedPubKey33);
  } catch {
    return false;
  }
}
