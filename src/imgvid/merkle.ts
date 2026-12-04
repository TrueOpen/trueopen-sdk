import { sha256 } from '../codec/hash';
import { concatBytes } from '../util/bytes';
import { isWellFormedUtf16 } from './request';

/**
 * The typed Merkle commitment of one image/video generation request (TrueOpen/imgvid-check
 * `ivc/merkle.py`): an RFC 6962 tree over SHA-256.
 *
 *   leaf = SHA256(0x00 || "IVC1" || type (1 byte) || u32be(len(request_id)) || request_id || u32be(index) || payload)
 *   node = SHA256(0x01 || left || right)
 *
 * request_id enters as its UTF-8 bytes. Leaf order, from the request parameters (S steps, c
 * denoiser calls per step): S*c DEN leaves, then S XIN leaves, then one FRAMES leaf, then one FILE
 * leaf (the SHA-256 of the delivered file), so the FILE leaf is the last of S*c + S + 2.
 */

/** Leaf types. */
export const IMGVID_LEAF = { DEN: 1, XIN: 2, FRAMES: 3, FILE: 4 } as const;
export type ImgvidLeafType = (typeof IMGVID_LEAF)[keyof typeof IMGVID_LEAF];

const LEAF_PREFIX = new Uint8Array([0x00, 0x49, 0x56, 0x43, 0x31]); // 0x00 || "IVC1"
const NODE_PREFIX = new Uint8Array([0x01]);
const utf8 = new TextEncoder();

function u32be(n: number): Uint8Array {
  if (!Number.isSafeInteger(n) || n < 0 || n > 0xffff_ffff) throw new RangeError(`not a u32: ${n}`);
  return new Uint8Array([(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]);
}

export function imgvidLeafHash(type: ImgvidLeafType, requestId: string, index: number, payload: Uint8Array): Uint8Array {
  // TextEncoder would turn a lone surrogate into U+FFFD; the reference cannot encode it at all.
  if (!isWellFormedUtf16(requestId)) throw new RangeError('request_id is not well-formed Unicode');
  const rid = utf8.encode(requestId);
  return sha256(concatBytes(LEAF_PREFIX, new Uint8Array([type]), u32be(rid.length), rid, u32be(index), payload));
}

export function imgvidNodeHash(left: Uint8Array, right: Uint8Array): Uint8Array {
  return sha256(concatBytes(NODE_PREFIX, left, right));
}

/** The largest power of two smaller than n (n >= 2). */
function split(n: number): number {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

/** RFC 6962 Merkle Tree Hash of the leaf hashes. */
export function imgvidRoot(leaves: readonly Uint8Array[]): Uint8Array {
  if (leaves.length === 0) throw new RangeError('empty tree');
  if (leaves.length === 1) return leaves[0]!;
  const k = split(leaves.length);
  return imgvidNodeHash(imgvidRoot(leaves.slice(0, k)), imgvidRoot(leaves.slice(k)));
}

/** RFC 6962 audit path of leaf m, bottom-up sibling hashes. */
export function imgvidAuditPath(leaves: readonly Uint8Array[], m: number): Uint8Array[] {
  const n = leaves.length;
  if (m < 0 || m >= n) throw new RangeError(`leaf ${m} out of range for ${n} leaves`);
  if (n === 1) return [];
  const k = split(n);
  return m < k
    ? [...imgvidAuditPath(leaves.slice(0, k), m), imgvidRoot(leaves.slice(k))]
    : [...imgvidAuditPath(leaves.slice(k), m - k), imgvidRoot(leaves.slice(0, k))];
}

/**
 * The root recomputed from leaf m of an n-leaf tree and its audit path (RFC 9162 §2.1.3.2), or
 * undefined when the path does not fit the position: m >= n, or a path too short or too long.
 */
export function imgvidRootFromPath(leaf: Uint8Array, m: number, n: number, path: readonly Uint8Array[]): Uint8Array | undefined {
  if (!Number.isSafeInteger(m) || !Number.isSafeInteger(n) || m < 0 || m >= n) return undefined;
  let fn = m;
  let sn = n - 1;
  let r = leaf;
  for (const p of path) {
    if (sn === 0) return undefined;
    if (fn % 2 === 1 || fn === sn) {
      r = imgvidNodeHash(p, r);
      if (fn % 2 === 0) {
        while (fn % 2 === 0 && fn !== 0) {
          fn = Math.floor(fn / 2);
          sn = Math.floor(sn / 2);
        }
      }
    } else {
      r = imgvidNodeHash(r, p);
    }
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }
  return sn === 0 ? r : undefined;
}

/** Number of leaves of a request: steps * callsPerStep + steps + 2. */
export function imgvidLeafCount(steps: number, callsPerStep: number): number {
  return steps * callsPerStep + steps + 2;
}

/** Global position of a leaf of `type` at `index` (each type counts from 0). */
export function imgvidLeafPosition(type: ImgvidLeafType, index: number, steps: number, callsPerStep: number): number {
  const den = steps * callsPerStep;
  const [count, first] =
    type === IMGVID_LEAF.DEN ? [den, 0] : type === IMGVID_LEAF.XIN ? [steps, den] : type === IMGVID_LEAF.FRAMES ? [1, den + steps] : [1, den + steps + 1];
  if (!Number.isSafeInteger(index) || index < 0 || index >= count) throw new RangeError('leaf index out of range');
  return first + index;
}
