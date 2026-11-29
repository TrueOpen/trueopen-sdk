import { ed25519, encodeToCurve } from '@noble/curves/ed25519';
import { sha512 } from '@noble/hashes/sha512';
import { concatBytes } from '../../src/util/bytes';

// Test-only ECVRF-EDWARDS25519-SHA512-ELL2 prover (RFC 9381 section 5.1, deterministic nonce of
// section 5.4.2.2). The SDK only verifies; tests need proofs for their own inputs. Its output is
// pinned to wire's published proof in ecvrf.test.ts.

const Point = ed25519.ExtendedPoint;
const N = ed25519.CURVE.n;
const DST = concatBytes(new TextEncoder().encode('ECVRF_edwards25519_XMD:SHA-512_ELL2_NU_'), Uint8Array.of(4));

const le = (b: Uint8Array): bigint => {
  let v = 0n;
  for (let i = b.length - 1; i >= 0; i--) v = (v << 8n) | BigInt(b[i]!);
  return v;
};
const toLE = (v: bigint, length: number): Uint8Array => {
  const out = new Uint8Array(length);
  for (let i = 0; i < length; i++) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
};

/** The 32-byte VRF public key of a 32-byte seed (the ed25519 public key). */
export function ecvrfPublicKey(seed: Uint8Array): Uint8Array {
  return ed25519.getPublicKey(seed);
}

/** The 80-byte proof of `alpha` under the key of `seed`. */
export function ecvrfProve(seed: Uint8Array, alpha: Uint8Array): Uint8Array {
  const expanded = sha512(seed);
  const head = expanded.slice(0, 32);
  head[0]! &= 248;
  head[31]! &= 127;
  head[31]! |= 64;
  const x = le(head) % N;
  const publicKey = ecvrfPublicKey(seed);
  const h = Point.fromAffine(encodeToCurve(concatBytes(publicKey, alpha), { DST }).toAffine());
  const hBytes = h.toRawBytes();
  const gamma = h.multiply(x).toRawBytes();
  const k = le(sha512(concatBytes(expanded.subarray(32), hBytes))) % N;
  const digest = sha512(concatBytes(Uint8Array.of(4, 2), publicKey, hBytes, gamma, Point.BASE.multiply(k).toRawBytes(), h.multiply(k).toRawBytes(), Uint8Array.of(0)));
  const c = le(digest.subarray(0, 16));
  const s = (k + c * x) % N;
  return concatBytes(gamma, toLE(c, 16), toLE(s, 32));
}
