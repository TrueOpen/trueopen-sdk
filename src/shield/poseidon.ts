import { strictHash32 } from '../codec/hash32';
import { TrueOpenError } from '../errors/errors';
import {
  POSEIDON_C,
  POSEIDON_M,
  POSEIDON_N_ROUNDS_F,
  POSEIDON_N_ROUNDS_P,
  POSEIDON_P,
  POSEIDON_S,
} from './poseidon-constants';

/** BN254 scalar field modulus r. */
export const BN254_FR_MODULUS =
  0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001n;

export const SHIELD_FIELD_BYTES = 32;

function invalidFr(why: string): TrueOpenError {
  return new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SHIELD_INVALID_FR', `invalid BN254 Fr scalar: ${why}`);
}

/** Reports whether b is exactly 32 zero bytes. */
export function isZero32(b: Uint8Array): boolean {
  if (b.length !== SHIELD_FIELD_BYTES) return false;
  for (let i = 0; i < SHIELD_FIELD_BYTES; i++) {
    if (b[i] !== 0) return false;
  }
  return true;
}

/** Converts a 32-byte big-endian buffer to bigint without reduction, rejecting values >= r. */
export function bytesToCanonicalFr(b: Uint8Array): bigint {
  if (!(b instanceof Uint8Array) || b.length !== SHIELD_FIELD_BYTES) {
    throw invalidFr(`expected ${SHIELD_FIELD_BYTES} bytes, got ${b instanceof Uint8Array ? b.length : typeof b}`);
  }
  let v = 0n;
  for (let i = 0; i < SHIELD_FIELD_BYTES; i++) {
    v = (v << 8n) | BigInt(b[i]!);
  }
  if (v >= BN254_FR_MODULUS) {
    throw invalidFr('value is >= BN254 Fr modulus');
  }
  return v;
}

/** Validates that b is a canonical 32-byte big-endian BN254 Fr scalar (< r). */
export function validateCanonicalFrBytes(b: Uint8Array): Uint8Array {
  bytesToCanonicalFr(b);
  return b;
}

/** Reports whether b is a canonical 32-byte big-endian BN254 Fr scalar (< r), without throwing. */
export function isCanonicalFrBytes(b: Uint8Array): boolean {
  try {
    bytesToCanonicalFr(b);
    return true;
  } catch {
    return false;
  }
}

/**
 * Decodes a Hash32 text (`0x` + 64 lowercase hex) that must be a nonzero canonical BN254 Fr
 * scalar, such as a SHIELD_NOTE refund target's note_commitment (which carries the shielded
 * refund_owner_binding). The chain rejects zero and values >= r.
 */
export function nonzeroCanonicalFrHash32(field: string, text: string): Uint8Array {
  const bytes = strictHash32(field, text);
  if (!isCanonicalFrBytes(bytes)) throw invalidFr(`${field} is >= BN254 Fr modulus`);
  if (isZero32(bytes)) throw invalidFr(`${field} must be nonzero`);
  return bytes;
}

/** Encodes a canonical BN254 Fr scalar [0, r-1] as 32 big-endian bytes. */
export function frToBytes32(v: bigint): Uint8Array {
  if (v < 0n || v >= BN254_FR_MODULUS) {
    throw invalidFr('scalar out of range [0, r - 1]');
  }
  const out = new Uint8Array(SHIELD_FIELD_BYTES);
  let cur = v;
  for (let i = SHIELD_FIELD_BYTES - 1; i >= 0; i--) {
    out[i] = Number(cur & 0xffn);
    cur >>= 8n;
  }
  return out;
}

/** Encodes an unsigned uint64 into 32 big-endian BN254 Fr bytes. */
export function uint64ToFrBytes(v: bigint): Uint8Array {
  if (v < 0n || v > (1n << 64n) - 1n) {
    throw invalidFr(`uint64 out of range: ${v.toString(10)}`);
  }
  return frToBytes32(v);
}

/** Zero-pads a canonical 20-byte Cosmos/EVM account address on the left to 32 big-endian bytes. */
export function addressToFrBytes(addr20: Uint8Array): Uint8Array {
  if (!(addr20 instanceof Uint8Array) || addr20.length !== 20) {
    throw invalidFr(`canonical address must be 20 bytes, got ${addr20 instanceof Uint8Array ? addr20.length : typeof addr20}`);
  }
  const out = new Uint8Array(SHIELD_FIELD_BYTES);
  out.set(addr20, SHIELD_FIELD_BYTES - 20);
  return out;
}

/** Projects a 32-byte SHA-256 digest into BN254 Fr via 253-bit truncation (out[0] = digest[0] & 0x1f). */
export function bytes32ToFr253(digest: Uint8Array): Uint8Array {
  if (!(digest instanceof Uint8Array) || digest.length !== SHIELD_FIELD_BYTES) {
    throw invalidFr(`digest must be 32 bytes, got ${digest instanceof Uint8Array ? digest.length : typeof digest}`);
  }
  const out = new Uint8Array(digest);
  out[0] = out[0]! & 0x1f;
  return out;
}

function addMod(a: bigint, b: bigint): bigint {
  const s = a + b;
  return s >= BN254_FR_MODULUS ? s - BN254_FR_MODULUS : s;
}

function mulMod(a: bigint, b: bigint): bigint {
  return (a * b) % BN254_FR_MODULUS;
}

function pow5Mod(x: bigint): bigint {
  const x2 = (x * x) % BN254_FR_MODULUS;
  const x4 = (x2 * x2) % BN254_FR_MODULUS;
  return (x4 * x) % BN254_FR_MODULUS;
}

function mix(state: bigint[], t: number, mat: readonly (readonly bigint[])[]): bigint[] {
  const next = new Array<bigint>(t).fill(0n);
  for (let i = 0; i < t; i++) {
    let acc = 0n;
    for (let j = 0; j < t; j++) {
      acc += mat[j]![i]! * state[j]!;
    }
    next[i] = acc % BN254_FR_MODULUS;
  }
  return next;
}

/**
 * Circomlib-compatible Poseidon hash over BN254 Fr for 1..4 canonical scalar inputs.
 * Matches circomlibjs and github.com/iden3/go-iden3-crypto/poseidon bit-for-bit.
 */
export function poseidonHashBigInts(inputs: readonly bigint[]): bigint {
  const n = inputs.length;
  if (n < 1 || n > 4) {
    throw invalidFr(`poseidon supports 1..4 inputs, got ${n}`);
  }
  const idx = n - 1;
  const t = n + 1;
  const nRoundsF = POSEIDON_N_ROUNDS_F;
  const nRoundsP = POSEIDON_N_ROUNDS_P[idx]!;
  const C = POSEIDON_C[idx]!;
  const S = POSEIDON_S[idx]!;
  const M = POSEIDON_M[idx]!;
  const P = POSEIDON_P[idx]!;

  let state: bigint[] = new Array<bigint>(t);
  state[0] = 0n;
  for (let i = 0; i < n; i++) {
    const v = inputs[i]!;
    if (v < 0n || v >= BN254_FR_MODULUS) {
      throw invalidFr(`poseidon input ${i} out of BN254 Fr range`);
    }
    state[i + 1] = v;
  }

  // Initial ARK.
  for (let i = 0; i < t; i++) {
    state[i] = addMod(state[i]!, C[i]!);
  }

  // First half full rounds - 1.
  for (let r = 0; r < nRoundsF / 2 - 1; r++) {
    for (let i = 0; i < t; i++) {
      state[i] = addMod(pow5Mod(state[i]!), C[(r + 1) * t + i]!);
    }
    state = mix(state, t, M);
  }

  // Last round of first half uses sparse pre-matrix P.
  for (let i = 0; i < t; i++) {
    state[i] = addMod(pow5Mod(state[i]!), C[(nRoundsF / 2) * t + i]!);
  }
  state = mix(state, t, P);

  // Partial rounds with sparse vectors S.
  const cPartialOffset = (nRoundsF / 2 + 1) * t;
  const sStride = 2 * t - 1;
  for (let r = 0; r < nRoundsP; r++) {
    const s0 = addMod(pow5Mod(state[0]!), C[cPartialOffset + r]!);
    state[0] = s0;
    const sOff = sStride * r;
    let newState0 = 0n;
    for (let j = 0; j < t; j++) {
      newState0 += S[sOff + j]! * state[j]!;
    }
    newState0 %= BN254_FR_MODULUS;
    for (let k = 1; k < t; k++) {
      state[k] = addMod(state[k]!, mulMod(s0, S[sOff + t + k - 1]!));
    }
    state[0] = newState0;
  }

  // Second half full rounds - 1.
  const cSecondOffset = cPartialOffset + nRoundsP;
  for (let r = 0; r < nRoundsF / 2 - 1; r++) {
    for (let i = 0; i < t; i++) {
      state[i] = addMod(pow5Mod(state[i]!), C[cSecondOffset + r * t + i]!);
    }
    state = mix(state, t, M);
  }

  // Final full round.
  for (let i = 0; i < t; i++) {
    state[i] = pow5Mod(state[i]!);
  }
  state = mix(state, t, M);

  return state[0]!;
}

/** Computes Poseidon over canonical 32-byte BN254 Fr buffers and returns 32 big-endian bytes. */
export function poseidonHashBytes(...inputs: readonly Uint8Array[]): Uint8Array {
  return frToBytes32(poseidonHashBigInts(inputs.map(bytesToCanonicalFr)));
}
