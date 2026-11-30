import { ed25519, encodeToCurve } from '@noble/curves/ed25519';
import { sha512 } from '@noble/hashes/sha512';
import { concatBytes } from '../util/bytes';

/**
 * Verification for the RFC 9381 ciphersuite ECVRF-EDWARDS25519-SHA512-ELL2 (suite 0x04).
 *
 * The proof is 80 bytes: Gamma (32, compressed point) || c (16, little-endian) || s (32,
 * little-endian). Verification is as strict as the reference implementations the chain uses:
 *
 * - the public key and Gamma must be canonical point encodings (y below the field prime, and no
 *   sign bit on a point whose x is zero), and must decode to a point on the curve;
 * - the public key must not be a small-order point (RFC 9381 section 5.4.5, "validate key");
 * - s must be below the group order.
 *
 * Everything here is variable time: it handles public values only.
 */

export const ECVRF_PUBLIC_KEY_BYTES = 32;
export const ECVRF_PROOF_BYTES = 80;
export const ECVRF_OUTPUT_BYTES = 64;

const SUITE = 0x04;
const POINT_BYTES = 32;
const CHALLENGE_BYTES = 16;

/** "ECVRF_" || h2c suite id || suite_string: the hash-to-curve domain separation tag. */
const H2C_DST = concatBytes(new TextEncoder().encode('ECVRF_edwards25519_XMD:SHA-512_ELL2_NU_'), Uint8Array.of(SUITE));

const Point = ed25519.ExtendedPoint;
type EdPoint = InstanceType<typeof Point>;
const GROUP_ORDER: bigint = ed25519.CURVE.n;

function littleEndian(bytes: Uint8Array): bigint {
  let v = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) v = (v << 8n) | BigInt(bytes[i]!);
  return v;
}

/** RFC 8032 point decoding, refusing every non-canonical encoding. Undefined when it is not a point. */
function decodePoint(bytes: Uint8Array): EdPoint | undefined {
  if (bytes.length !== POINT_BYTES) return undefined;
  try {
    // zip215 = false: y must be below the field prime; x = 0 with the sign bit set is refused.
    return Point.fromHex(Uint8Array.from(bytes), false);
  } catch {
    return undefined;
  }
}

/**
 * ECVRF_encode_to_curve with the hash-to-curve suite edwards25519_XMD:SHA-512_ELL2_NU_: the
 * point H for a public key and an input, as its 32-byte encoding. The salt is the public key.
 */
export function ecvrfEncodeToCurve(publicKey: Uint8Array, alpha: Uint8Array): Uint8Array {
  return hashToPoint(publicKey, alpha).toRawBytes();
}

function hashToPoint(publicKey: Uint8Array, alpha: Uint8Array): EdPoint {
  const h = encodeToCurve(concatBytes(publicKey, alpha), { DST: H2C_DST });
  return Point.fromAffine(h.toAffine());
}

/** ECVRF_challenge_generation: the first 16 bytes of the hash of the five points, as an integer. */
function challenge(publicKey: Uint8Array, h: Uint8Array, gamma: Uint8Array, u: Uint8Array, v: Uint8Array): bigint {
  const digest = sha512(concatBytes(Uint8Array.of(SUITE, 0x02), publicKey, h, gamma, u, v, Uint8Array.of(0x00)));
  return littleEndian(digest.subarray(0, CHALLENGE_BYTES));
}

/**
 * ECVRF_verify. Returns the 64-byte VRF output (beta) of a valid proof, or undefined when the
 * key, the proof or the input does not verify. Never throws on malformed input.
 */
export function ecvrfVerify(publicKey: Uint8Array, alpha: Uint8Array, proof: Uint8Array): Uint8Array | undefined {
  if (publicKey.length !== ECVRF_PUBLIC_KEY_BYTES || proof.length !== ECVRF_PROOF_BYTES) return undefined;
  const y = decodePoint(publicKey);
  if (y === undefined || y.isSmallOrder()) return undefined;
  const gammaBytes = proof.subarray(0, POINT_BYTES);
  const gamma = decodePoint(gammaBytes);
  if (gamma === undefined) return undefined;
  const c = littleEndian(proof.subarray(POINT_BYTES, POINT_BYTES + CHALLENGE_BYTES));
  const s = littleEndian(proof.subarray(POINT_BYTES + CHALLENGE_BYTES));
  if (s >= GROUP_ORDER) return undefined;

  const h = hashToPoint(publicKey, alpha);
  // U = s*B - c*Y, V = s*H - c*Gamma.
  // The base point has a precomputed table; its multiply refuses a zero scalar.
  const sB = s === 0n ? Point.ZERO : Point.BASE.multiply(s);
  const u = sB.subtract(y.multiplyUnsafe(c));
  const v = h.multiplyUnsafe(s).subtract(gamma.multiplyUnsafe(c));
  if (challenge(publicKey, h.toRawBytes(), gammaBytes, u.toRawBytes(), v.toRawBytes()) !== c) return undefined;
  // ECVRF_proof_to_hash: Hash(suite || 0x03 || cofactor * Gamma || 0x00).
  return sha512(concatBytes(Uint8Array.of(SUITE, 0x03), gamma.clearCofactor().toRawBytes(), Uint8Array.of(0x00)));
}
