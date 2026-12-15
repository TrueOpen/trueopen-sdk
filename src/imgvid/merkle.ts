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

/** Default target latent block size (`b_lat`) of `ivc4` chunked 3D-VAE video. */
export const DEFAULT_IVC4_B_LAT = 2;
/** Default causal warmup latent window (`w_warmup`) of `ivc4` chunked 3D-VAE video. */
export const DEFAULT_IVC4_W_WARMUP = 2;

/** Domain tags for RFC 6962 multimodal Merkle trees (`0x00 || tag4B || ...`). */
export const IMGVID_TREE_TAG = { IVC1: 'IVC1', IVC4: 'IVC4', ASR1: 'ASR1' } as const;
export type ImgvidTreeTag = (typeof IMGVID_TREE_TAG)[keyof typeof IMGVID_TREE_TAG];

/** IVC1 leaf types. */
export const IMGVID_LEAF = { DEN: 1, XIN: 2, FRAMES: 3, FILE: 4 } as const;
export type ImgvidLeafType = (typeof IMGVID_LEAF)[keyof typeof IMGVID_LEAF];

/** IVC4 leaf types (`[DEN * (steps*cps), ZLAT(1), CHUNK_FRAMES * numChunks, FILE(1)]`). */
export const IVC4_LEAF = { DEN: 1, ZLAT: 2, CHUNK_FRAMES: 3, FILE: 4 } as const;
export type Ivc4LeafType = (typeof IVC4_LEAF)[keyof typeof IVC4_LEAF];

/** ASR1 leaf types (`[HEAD(1), CHUNK * K, FILE(1)]`). */
export const ASR1_LEAF = { HEAD: 1, CHUNK: 2, FILE: 4 } as const;
export type Asr1LeafType = (typeof ASR1_LEAF)[keyof typeof ASR1_LEAF];

const LEAF_PREFIXES: Readonly<Record<ImgvidTreeTag, Uint8Array>> = {
  IVC1: new Uint8Array([0x00, 0x49, 0x56, 0x43, 0x31]), // 0x00 || "IVC1"
  IVC4: new Uint8Array([0x00, 0x49, 0x56, 0x43, 0x34]), // 0x00 || "IVC4"
  ASR1: new Uint8Array([0x00, 0x41, 0x53, 0x52, 0x31]), // 0x00 || "ASR1"
};
const NODE_PREFIX = new Uint8Array([0x01]);
const utf8 = new TextEncoder();

function u32be(n: number): Uint8Array {
  if (!Number.isSafeInteger(n) || n < 0 || n > 0xffff_ffff) throw new RangeError(`not a u32: ${n}`);
  return new Uint8Array([(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]);
}

function taggedLeafHash(
  tag: ImgvidTreeTag,
  type: number,
  requestId: string,
  index: number,
  payload: Uint8Array,
): Uint8Array {
  // TextEncoder would turn a lone surrogate into U+FFFD; the reference cannot encode it at all.
  if (!isWellFormedUtf16(requestId)) throw new RangeError('request_id is not well-formed Unicode');
  const prefix = LEAF_PREFIXES[tag];
  if (prefix === undefined) throw new RangeError(`unsupported Merkle tree tag: ${String(tag)}`);
  if (!Number.isSafeInteger(type) || type < 0 || type > 0xff) throw new RangeError(`not a leaf type byte: ${type}`);
  const rid = utf8.encode(requestId);
  return sha256(concatBytes(prefix, new Uint8Array([type]), u32be(rid.length), rid, u32be(index), payload));
}

export function imgvidLeafHash(
  type: ImgvidLeafType,
  requestId: string,
  index: number,
  payload: Uint8Array,
  tag: ImgvidTreeTag = IMGVID_TREE_TAG.IVC1,
): Uint8Array {
  return taggedLeafHash(tag, type, requestId, index, payload);
}

export function ivc4LeafHash(type: Ivc4LeafType, requestId: string, index: number, payload: Uint8Array): Uint8Array {
  return taggedLeafHash(IMGVID_TREE_TAG.IVC4, type, requestId, index, payload);
}

export function ivc4FileLeafHash(requestId: string, fileSha256: Uint8Array): Uint8Array {
  return taggedLeafHash(IMGVID_TREE_TAG.IVC4, IVC4_LEAF.FILE, requestId, 0, fileSha256);
}

export function asr1LeafHash(type: Asr1LeafType, requestId: string, index: number, payload: Uint8Array): Uint8Array {
  return taggedLeafHash(IMGVID_TREE_TAG.ASR1, type, requestId, index, payload);
}

export function asr1FileLeafHash(requestId: string, fileSha256: Uint8Array): Uint8Array {
  return taggedLeafHash(IMGVID_TREE_TAG.ASR1, ASR1_LEAF.FILE, requestId, 0, fileSha256);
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

/**
 * Number of chunked 3D-VAE chunks for `frames` pixel frames under `ivc4`
 * (`frames = 1 + 4 * (T_lat - 1)`, e.g. `frames = 121, bLat = 2` -> `T_lat = 31` -> `15` chunks).
 */
export function ivc4ChunkCount(frames: number, bLat: number = DEFAULT_IVC4_B_LAT): number {
  if (!Number.isSafeInteger(frames) || frames < 1 || (frames - 1) % 4 !== 0) {
    throw new RangeError(`invalid ivc4 frames=${frames} (must equal 1 + 4*(T_lat - 1))`);
  }
  const effectiveBLat = bLat === 0 ? DEFAULT_IVC4_B_LAT : bLat;
  if (!Number.isSafeInteger(effectiveBLat) || effectiveBLat < 1) {
    throw new RangeError(`invalid ivc4 b_lat=${bLat}`);
  }
  const tLat = 1 + (frames - 1) / 4;
  const firstLat = Math.min(tLat, 1 + effectiveBLat);
  const rem = tLat - firstLat;
  return 1 + (rem > 0 ? Math.ceil(rem / effectiveBLat) : 0);
}

/**
 * Total leaf count of an `ivc4` commitment tree:
 * `n = steps * callsPerStep (DEN) + 1 (ZLAT) + ivc4ChunkCount(frames, bLat) (CHUNK_FRAMES) + 1 (FILE)`.
 */
export function ivc4LeafCount(
  steps: number,
  callsPerStep: number,
  frames: number,
  bLat: number = DEFAULT_IVC4_B_LAT,
): number {
  if (!Number.isSafeInteger(steps) || steps < 2 || !Number.isSafeInteger(callsPerStep) || callsPerStep < 1) {
    throw new RangeError(`invalid ivc4 spec steps=${steps} calls_per_step=${callsPerStep}`);
  }
  const numChunks = ivc4ChunkCount(frames, bLat);
  return steps * callsPerStep + 1 + numChunks + 1;
}

/** Global position of a leaf in an `ivc4` commitment tree (each type counts from 0). */
export function ivc4LeafPosition(
  type: Ivc4LeafType,
  index: number,
  steps: number,
  callsPerStep: number,
  frames: number,
  bLat: number = DEFAULT_IVC4_B_LAT,
): number {
  if (!Number.isSafeInteger(steps) || steps < 2 || !Number.isSafeInteger(callsPerStep) || callsPerStep < 1) {
    throw new RangeError(`invalid ivc4 spec steps=${steps} calls_per_step=${callsPerStep}`);
  }
  const den = steps * callsPerStep;
  const numChunks = ivc4ChunkCount(frames, bLat);
  const [count, first] =
    type === IVC4_LEAF.DEN
      ? [den, 0]
      : type === IVC4_LEAF.ZLAT
        ? [1, den]
        : type === IVC4_LEAF.CHUNK_FRAMES
          ? [numChunks, den + 1]
          : [1, den + 1 + numChunks];
  if (!Number.isSafeInteger(index) || index < 0 || index >= count) throw new RangeError('leaf index out of range');
  return first + index;
}

/**
 * Total leaf count of a `SPEECH_TRANSCRIBE_V1` (`ASR1`) commitment tree with `chunks` 30-second audio chunks:
 * `leaves = [HEAD(1), CHUNK_0..CHUNK_{K-1}(K), FILE(1)]`, so `n = chunks + 2` and `FILE` is at `chunks + 1`.
 */
export function asr1LeafCount(chunks: number): number {
  if (!Number.isSafeInteger(chunks) || chunks < 1) {
    throw new RangeError(`invalid ASR1 chunk count: ${chunks}`);
  }
  return chunks + 2;
}
