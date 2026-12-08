import { createCipheriv, createDecipheriv } from 'node:crypto';
import { randomBytes } from '@noble/hashes/utils';
import { canonicalHashBytes } from '../codec/domain-hash';
import { TrueOpenError } from '../errors/errors';
import { bytesEqual } from '../util/bytes';
import { isCanonicalFrBytes, isZero32, validateCanonicalFrBytes } from './poseidon';

export const SHIELD_VIEWING_KEY_DOMAIN = 'TRUEOPEN_SHIELD_VIEWING_KEY_V1';
export const SHIELD_VIEWTAG_DOMAIN = 'TRUEOPEN_SHIELD_VIEWTAG_V1';
export const SHIELD_MEMO_AAD_DOMAIN = 'TRUEOPEN_SHIELD_MEMO_AAD_V1';

export const SHIELD_MEMO_VERSION_V1 = 0x01;
export const SHIELD_MEMO_VIEWING_KEY_BYTES = 32;
export const SHIELD_MEMO_NONCE_BYTES = 12;
export const SHIELD_MEMO_VIEW_TAG_BYTES = 2;
export const SHIELD_MEMO_GCM_TAG_BYTES = 16;
export const SHIELD_MEMO_BASE_PLAINTEXT_BYTES = 41; // 1B noteKind + 8B amount_be64 + 32B rho
export const SHIELD_MEMO_MIN_BYTES = 72; // 1B version + 12B nonce + 2B view_tag + 41B plaintext + 16B GCM tag
export const SHIELD_MEMO_MAX_BYTES = 256; // max_encrypted_memo_bytes
export const SHIELD_MEMO_MAX_META_BYTES = SHIELD_MEMO_MAX_BYTES - SHIELD_MEMO_MIN_BYTES; // 184B

export const SHIELD_MEMO_NOTE_KIND = {
  DEPOSIT: 1,
  CHANGE: 2,
  MERGE_SPLIT: 3,
  REFUND: 4,
} as const;

export type ShieldMemoNoteKind =
  | (typeof SHIELD_MEMO_NOTE_KIND)[keyof typeof SHIELD_MEMO_NOTE_KIND]
  | number;

export interface ShieldMemoPayload {
  /** 1-byte note kind tag (`1=DEPOSIT`, `2=CHANGE`, `3=MERGE_SPLIT`, `4=REFUND`, or custom `[0..255]`). */
  readonly noteKind: ShieldMemoNoteKind;
  /** Note value in uint64 atomic units. */
  readonly amount: bigint;
  /** 32-byte canonical BN254 Fr note randomness `rho`. */
  readonly rho: Uint8Array;
  /** Optional application metadata (`0..184` bytes so total envelope `<= 256` bytes). */
  readonly meta?: Uint8Array;
}

const enc = new TextEncoder();
const VIEWING_KEY_DOMAIN_BYTES = enc.encode(SHIELD_VIEWING_KEY_DOMAIN);
const VIEWTAG_DOMAIN_BYTES = enc.encode(SHIELD_VIEWTAG_DOMAIN); // 26 bytes
const MEMO_AAD_DOMAIN_BYTES = enc.encode(SHIELD_MEMO_AAD_DOMAIN); // 26 bytes
const U64_MAX = (1n << 64n) - 1n;

function invalidMemo(why: string): TrueOpenError {
  return new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SHIELD_INVALID', `shield memo: ${why}`);
}

function validateViewingKey(viewingKey: Uint8Array): void {
  if (!(viewingKey instanceof Uint8Array) || viewingKey.length !== SHIELD_MEMO_VIEWING_KEY_BYTES) {
    throw invalidMemo(`viewingKey must be ${SHIELD_MEMO_VIEWING_KEY_BYTES} bytes`);
  }
}

/**
 * Derives the 32-byte symmetric self-encryption viewing key from a 32-byte canonical spend secret `sk`
 * using `H_FIELDS_V1` domain-separated framing:
 *   `SHA256(u64_be(len("TRUEOPEN_SHIELD_VIEWING_KEY_V1")) || "TRUEOPEN_SHIELD_VIEWING_KEY_V1" || u64_be(32) || sk)`
 */
export function deriveShieldViewingKey(spendSecret: Uint8Array): Uint8Array {
  validateCanonicalFrBytes(spendSecret);
  if (isZero32(spendSecret)) {
    throw invalidMemo('spendSecret must be nonzero');
  }
  return canonicalHashBytes(VIEWING_KEY_DOMAIN_BYTES, spendSecret);
}

// ---------------------------------------------------------------------------
// Zero-allocation 2-block FIPS 180-4 SHA-256 View-Tag Engine
// Preimage: "TRUEOPEN_SHIELD_VIEWTAG_V1" (26B) || viewingKey (32B) || nonce (12B) = 70 bytes (560 bits).
// ---------------------------------------------------------------------------

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const SCRATCH_W = new Uint32Array(64);

interface PrecomputedViewTagWords {
  readonly keyCopy: Uint8Array;
  /** First 14 big-endian u32 words (bytes 0..56) + top 16 bits of word 14 (bytes 56..58). */
  readonly fixedWords: Uint32Array;
  readonly w14High16: number;
}

const VIEW_TAG_KEY_CACHE = new WeakMap<Uint8Array, PrecomputedViewTagWords>();

function getPrecomputedViewTagWords(viewingKey: Uint8Array): PrecomputedViewTagWords {
  const cached = VIEW_TAG_KEY_CACHE.get(viewingKey);
  if (cached !== undefined && bytesEqual(cached.keyCopy, viewingKey)) {
    return cached;
  }
  // Combine 26B domain + 32B viewingKey = 58 fixed prefix bytes.
  const prefix = new Uint8Array(58);
  prefix.set(VIEWTAG_DOMAIN_BYTES, 0);
  prefix.set(viewingKey, 26);
  const fixedWords = new Uint32Array(14);
  for (let i = 0; i < 14; i++) {
    const o = i * 4;
    fixedWords[i] =
      ((prefix[o]! << 24) | (prefix[o + 1]! << 16) | (prefix[o + 2]! << 8) | prefix[o + 3]!) >>> 0;
  }
  const w14High16 = ((prefix[56]! << 24) | (prefix[57]! << 16)) >>> 0;
  const entry: PrecomputedViewTagWords = {
    keyCopy: new Uint8Array(viewingKey),
    fixedWords,
    w14High16,
  };
  VIEW_TAG_KEY_CACHE.set(viewingKey, entry);
  return entry;
}

/**
 * Computes the top 16 bits `(tag0 << 8) | tag1` of `SHA256("TRUEOPEN_SHIELD_VIEWTAG_V1" || viewingKey || buf[nonceOffset..nonceOffset+12])`
 * with zero heap allocations.
 */
function computeViewTagU16Fast(
  pre: PrecomputedViewTagWords,
  buf: Uint8Array,
  nonceOffset: number,
): number {
  const W = SCRATCH_W;
  const fw = pre.fixedWords;

  // --- Block 0 (bytes 0..64): 58B fixed prefix + nonce[0..6] ---
  W[0] = fw[0]!;
  W[1] = fw[1]!;
  W[2] = fw[2]!;
  W[3] = fw[3]!;
  W[4] = fw[4]!;
  W[5] = fw[5]!;
  W[6] = fw[6]!;
  W[7] = fw[7]!;
  W[8] = fw[8]!;
  W[9] = fw[9]!;
  W[10] = fw[10]!;
  W[11] = fw[11]!;
  W[12] = fw[12]!;
  W[13] = fw[13]!;
  W[14] = (pre.w14High16 | (buf[nonceOffset]! << 8) | buf[nonceOffset + 1]!) >>> 0;
  W[15] =
    ((buf[nonceOffset + 2]! << 24) |
      (buf[nonceOffset + 3]! << 16) |
      (buf[nonceOffset + 4]! << 8) |
      buf[nonceOffset + 5]!) >>>
    0;

  for (let i = 16; i < 64; i++) {
    const w15 = W[i - 15]!;
    const s0 = (((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3)) >>> 0;
    const w2 = W[i - 2]!;
    const s1 = (((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10)) >>> 0;
    W[i] = (W[i - 16]! + s0 + W[i - 7]! + s1) >>> 0;
  }

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  let a = h0;
  let b = h1;
  let c = h2;
  let d = h3;
  let e = h4;
  let f = h5;
  let g = h6;
  let h = h7;

  for (let i = 0; i < 64; i++) {
    const S1 = (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))) >>> 0;
    const ch = ((e & f) ^ (~e & g)) >>> 0;
    const temp1 = (h + S1 + ch + SHA256_K[i]! + W[i]!) >>> 0;
    const S0 = (((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))) >>> 0;
    const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
    const temp2 = (S0 + maj) >>> 0;

    h = g;
    g = f;
    f = e;
    e = (d + temp1) >>> 0;
    d = c;
    c = b;
    b = a;
    a = (temp1 + temp2) >>> 0;
  }

  h0 = (h0 + a) >>> 0;
  h1 = (h1 + b) >>> 0;
  h2 = (h2 + c) >>> 0;
  h3 = (h3 + d) >>> 0;
  h4 = (h4 + e) >>> 0;
  h5 = (h5 + f) >>> 0;
  h6 = (h6 + g) >>> 0;
  h7 = (h7 + h) >>> 0;

  // --- Block 1 (bytes 64..70 + 0x80 + zeros + 560-bit length): nonce[6..12] ---
  W[0] =
    ((buf[nonceOffset + 6]! << 24) |
      (buf[nonceOffset + 7]! << 16) |
      (buf[nonceOffset + 8]! << 8) |
      buf[nonceOffset + 9]!) >>>
    0;
  W[1] = ((buf[nonceOffset + 10]! << 24) | (buf[nonceOffset + 11]! << 16) | 0x00008000) >>> 0;
  W[2] = 0;
  W[3] = 0;
  W[4] = 0;
  W[5] = 0;
  W[6] = 0;
  W[7] = 0;
  W[8] = 0;
  W[9] = 0;
  W[10] = 0;
  W[11] = 0;
  W[12] = 0;
  W[13] = 0;
  W[14] = 0;
  W[15] = 560; // 70 bytes * 8 bits = 560

  for (let i = 16; i < 64; i++) {
    const w15 = W[i - 15]!;
    const s0 = (((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3)) >>> 0;
    const w2 = W[i - 2]!;
    const s1 = (((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10)) >>> 0;
    W[i] = (W[i - 16]! + s0 + W[i - 7]! + s1) >>> 0;
  }

  a = h0;
  b = h1;
  c = h2;
  d = h3;
  e = h4;
  f = h5;
  g = h6;
  h = h7;

  for (let i = 0; i < 64; i++) {
    const S1 = (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))) >>> 0;
    const ch = ((e & f) ^ (~e & g)) >>> 0;
    const temp1 = (h + S1 + ch + SHA256_K[i]! + W[i]!) >>> 0;
    const S0 = (((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))) >>> 0;
    const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
    const temp2 = (S0 + maj) >>> 0;

    h = g;
    g = f;
    f = e;
    e = (d + temp1) >>> 0;
    d = c;
    c = b;
    b = a;
    a = (temp1 + temp2) >>> 0;
  }

  const finalH0 = (h0 + a) >>> 0;
  return finalH0 >>> 16;
}

/**
 * Computes the 2-byte deterministic view tag:
 *   `SHA256("TRUEOPEN_SHIELD_VIEWTAG_V1" || viewingKey || nonce12)[0..2]`
 */
export function computeMemoViewTag(viewingKey: Uint8Array, nonce12: Uint8Array): Uint8Array {
  validateViewingKey(viewingKey);
  if (!(nonce12 instanceof Uint8Array) || nonce12.length !== SHIELD_MEMO_NONCE_BYTES) {
    throw invalidMemo(`nonce12 must be ${SHIELD_MEMO_NONCE_BYTES} bytes`);
  }
  const pre = getPrecomputedViewTagWords(viewingKey);
  const tag16 = computeViewTagU16Fast(pre, nonce12, 0);
  return new Uint8Array([(tag16 >>> 8) & 0xff, tag16 & 0xff]);
}

function buildMemoAad(version: number, tag0: number, tag1: number): Uint8Array {
  const aad = new Uint8Array(MEMO_AAD_DOMAIN_BYTES.length + 3);
  aad.set(MEMO_AAD_DOMAIN_BYTES, 0);
  aad[MEMO_AAD_DOMAIN_BYTES.length] = version;
  aad[MEMO_AAD_DOMAIN_BYTES.length + 1] = tag0;
  aad[MEMO_AAD_DOMAIN_BYTES.length + 2] = tag1;
  return aad;
}

/**
 * Encrypts a shielded note recovery payload into the canonical V1 self-encrypted memo wire format
 * (`72 bytes` base envelope, `<= 256 bytes` with optional `meta`):
 *   `version(1B = 0x01) || nonce(12B) || view_tag(2B) || AES-256-GCM(ciphertext || tag16)`
 */
export function encryptShieldMemo(
  viewingKey: Uint8Array,
  payload: ShieldMemoPayload,
  nonce12?: Uint8Array,
): Uint8Array {
  validateViewingKey(viewingKey);
  if (!Number.isInteger(payload.noteKind) || payload.noteKind < 0 || payload.noteKind > 0xff) {
    throw invalidMemo(`noteKind must be an integer byte in [0, 255], got ${String(payload.noteKind)}`);
  }
  if (typeof payload.amount !== 'bigint' || payload.amount < 0n || payload.amount > U64_MAX) {
    throw invalidMemo('amount must be a bigint in uint64 range [0, 2^64 - 1]');
  }
  validateCanonicalFrBytes(payload.rho);

  const meta = payload.meta;
  if (meta !== undefined && !(meta instanceof Uint8Array)) {
    throw invalidMemo('meta must be a Uint8Array when provided');
  }
  const metaLen = meta?.length ?? 0;
  if (metaLen > SHIELD_MEMO_MAX_META_BYTES) {
    throw invalidMemo(
      `meta length ${metaLen} exceeds maximum ${SHIELD_MEMO_MAX_META_BYTES} (256-byte max_encrypted_memo_bytes)`,
    );
  }

  const nonce = nonce12 ?? randomBytes(SHIELD_MEMO_NONCE_BYTES);
  if (!(nonce instanceof Uint8Array) || nonce.length !== SHIELD_MEMO_NONCE_BYTES) {
    throw invalidMemo(`nonce12 must be ${SHIELD_MEMO_NONCE_BYTES} bytes`);
  }

  const pre = getPrecomputedViewTagWords(viewingKey);
  const tag16 = computeViewTagU16Fast(pre, nonce, 0);
  const tag0 = (tag16 >>> 8) & 0xff;
  const tag1 = tag16 & 0xff;

  const pt = new Uint8Array(SHIELD_MEMO_BASE_PLAINTEXT_BYTES + metaLen);
  pt[0] = payload.noteKind;
  new DataView(pt.buffer, pt.byteOffset, pt.byteLength).setBigUint64(1, payload.amount, false);
  pt.set(payload.rho, 9);
  if (meta !== undefined && metaLen > 0) {
    pt.set(meta, SHIELD_MEMO_BASE_PLAINTEXT_BYTES);
  }

  const aad = buildMemoAad(SHIELD_MEMO_VERSION_V1, tag0, tag1);
  const cipher = createCipheriv('aes-256-gcm', viewingKey, nonce, {
    authTagLength: SHIELD_MEMO_GCM_TAG_BYTES,
  });
  cipher.setAAD(aad);
  const c1 = cipher.update(pt);
  const c2 = cipher.final();
  const authTag = cipher.getAuthTag();

  const out = new Uint8Array(1 + SHIELD_MEMO_NONCE_BYTES + SHIELD_MEMO_VIEW_TAG_BYTES + c1.length + c2.length + authTag.length);
  out[0] = SHIELD_MEMO_VERSION_V1;
  out.set(nonce, 1);
  out[13] = tag0;
  out[14] = tag1;
  let offset = 15;
  out.set(c1, offset);
  offset += c1.length;
  out.set(c2, offset);
  offset += c2.length;
  out.set(authTag, offset);
  return out;
}

function decryptMemoAesGcm(viewingKey: Uint8Array, memo: Uint8Array): ShieldMemoPayload | null {
  try {
    const nonce = memo.subarray(1, 13);
    const tag0 = memo[13]!;
    const tag1 = memo[14]!;
    const aad = buildMemoAad(SHIELD_MEMO_VERSION_V1, tag0, tag1);
    const ctEnd = memo.length - SHIELD_MEMO_GCM_TAG_BYTES;
    const ciphertext = memo.subarray(15, ctEnd);
    const authTag = memo.subarray(ctEnd);

    const decipher = createDecipheriv('aes-256-gcm', viewingKey, nonce, {
      authTagLength: SHIELD_MEMO_GCM_TAG_BYTES,
    });
    decipher.setAAD(aad);
    decipher.setAuthTag(authTag);
    const p1 = decipher.update(ciphertext);
    const p2 = decipher.final();
    const ptLen = p1.length + p2.length;
    if (ptLen < SHIELD_MEMO_BASE_PLAINTEXT_BYTES) {
      return null;
    }
    const pt = p2.length === 0 ? new Uint8Array(p1.buffer, p1.byteOffset, p1.byteLength) : (() => {
      const joined = new Uint8Array(ptLen);
      joined.set(p1, 0);
      joined.set(p2, p1.length);
      return joined;
    })();

    const rho = new Uint8Array(32);
    rho.set(pt.subarray(9, 41));
    if (!isCanonicalFrBytes(rho)) {
      return null;
    }
    const amount = new DataView(pt.buffer, pt.byteOffset, pt.byteLength).getBigUint64(1, false);
    const noteKind = pt[0]!;
    if (ptLen > SHIELD_MEMO_BASE_PLAINTEXT_BYTES) {
      const meta = new Uint8Array(ptLen - SHIELD_MEMO_BASE_PLAINTEXT_BYTES);
      meta.set(pt.subarray(SHIELD_MEMO_BASE_PLAINTEXT_BYTES));
      return { noteKind, amount, rho, meta };
    }
    return { noteKind, amount, rho };
  } catch {
    return null;
  }
}

/**
 * Fast-scans a candidate on-chain encrypted memo using the `2-Byte View Tag` filter FIRST:
 * 1. Verifies `72 <= memo.length <= 256` and `memo[0] === 0x01`.
 * 2. Computes the 2-byte `view_tag` with zero heap allocations and immediately returns `null`
 *    for `65535/65536` (`99.9985%`) of foreign memos without invoking AES-256-GCM.
 * 3. Only runs authenticated AES-256-GCM decryption when the 2-byte `view_tag` matches.
 */
export function tryDecryptShieldMemo(
  viewingKey: Uint8Array,
  memo: Uint8Array,
): ShieldMemoPayload | null {
  validateViewingKey(viewingKey);
  if (
    !(memo instanceof Uint8Array) ||
    memo.length < SHIELD_MEMO_MIN_BYTES ||
    memo.length > SHIELD_MEMO_MAX_BYTES ||
    memo[0] !== SHIELD_MEMO_VERSION_V1
  ) {
    return null;
  }
  const pre = getPrecomputedViewTagWords(viewingKey);
  const tag16 = computeViewTagU16Fast(pre, memo, 1);
  if (((tag16 >>> 8) & 0xff) !== memo[13] || (tag16 & 0xff) !== memo[14]) {
    return null;
  }
  return decryptMemoAesGcm(viewingKey, memo);
}

/**
 * Compiled viewing-key matcher that hoists viewingKey validation and fixed SHA-256 prefix word
 * precomputation outside tight 1M+ leaf scan loops while calling identical `2-Byte View Tag` +
 * AES-256-GCM decryption semantics.
 */
export function createShieldMemoDecryptor(
  viewingKey: Uint8Array,
): (memo: Uint8Array) => ShieldMemoPayload | null {
  validateViewingKey(viewingKey);
  const frozenKey = new Uint8Array(viewingKey);
  const pre = getPrecomputedViewTagWords(frozenKey);
  return (memo: Uint8Array): ShieldMemoPayload | null => {
    if (
      memo.length < SHIELD_MEMO_MIN_BYTES ||
      memo.length > SHIELD_MEMO_MAX_BYTES ||
      memo[0] !== SHIELD_MEMO_VERSION_V1
    ) {
      return null;
    }
    const tag16 = computeViewTagU16Fast(pre, memo, 1);
    if (((tag16 >>> 8) & 0xff) !== memo[13] || (tag16 & 0xff) !== memo[14]) {
      return null;
    }
    return decryptMemoAesGcm(frozenKey, memo);
  };
}

/**
 * Baseline full AES-256-GCM trial decryption WITHOUT the 2-byte view-tag short-circuit
 * (still enforcing full AAD + GCM tag + view_tag authenticity). Useful for benchmarking
 * the speedup of `tryDecryptShieldMemo` against naive per-leaf AEAD trial decryption.
 */
export function tryDecryptShieldMemoFullAesTrial(
  viewingKey: Uint8Array,
  memo: Uint8Array,
): ShieldMemoPayload | null {
  validateViewingKey(viewingKey);
  if (
    !(memo instanceof Uint8Array) ||
    memo.length < SHIELD_MEMO_MIN_BYTES ||
    memo.length > SHIELD_MEMO_MAX_BYTES ||
    memo[0] !== SHIELD_MEMO_VERSION_V1
  ) {
    return null;
  }
  const res = decryptMemoAesGcm(viewingKey, memo);
  if (res === null) return null;
  // Confirm view_tag consistency as well.
  const pre = getPrecomputedViewTagWords(viewingKey);
  const tag16 = computeViewTagU16Fast(pre, memo, 1);
  if (((tag16 >>> 8) & 0xff) !== memo[13] || (tag16 & 0xff) !== memo[14]) {
    return null;
  }
  return res;
}
