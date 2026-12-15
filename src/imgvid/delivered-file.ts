import { parseStrictJson } from '../codec/canonical-json';
import { sha256 } from '../codec/hash';
import { TrueOpenError, dataError } from '../errors/errors';
import { fromHex, toHex } from '../util/bytes';
import {
  DEFAULT_IVC4_B_LAT,
  IMGVID_LEAF,
  asr1FileLeafHash,
  asr1LeafCount,
  imgvidLeafCount,
  imgvidLeafHash,
  imgvidLeafPosition,
  imgvidRootFromPath,
  ivc4FileLeafHash,
  ivc4LeafCount,
} from './merkle';
import { isWellFormedUtf16 } from './request';
import type { ImgvidModel, ImgvidRegistry, ImgvidRequest } from './request';

/**
 * The delivered PNG / MP4 of an image/video request, checked against the request's root on chain
 * (TrueOpen/imgvid-check `ivc/gateway.py` `check_file`): the file's SHA-256 is the FILE leaf, the
 * last leaf of the commitment, and its audit path must lead to the root. The gateway runs the same
 * check before it accepts a file; a client runs it on the file it receives, so it trusts the chain
 * and not the gateway.
 */

/** The audit path of the FILE leaf, as the Worker produces it (`ivc proof`). */
export interface ImgvidFileProof {
  readonly requestId: string;
  readonly nLeaves: number;
  readonly index: number;
  /** Sibling hashes, bottom-up, each 64 hex. */
  readonly path: readonly string[];
}

/** The gateway's receipt body: request, root, the file's SHA-256 and size. */
export interface ImgvidFileReceipt {
  readonly requestId: string;
  /** 64 lowercase hex, no 0x. */
  readonly root: string;
  /** 64 lowercase hex, no 0x. */
  readonly fileSha256: string;
  readonly size: number;
}

/** Reads the reference's proof JSON (`request_id`, `n_leaves`, `index`, `path`). */
export function imgvidFileProofFromJson(json: unknown): ImgvidFileProof {
  const bad = (why: string): TrueOpenError => new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_IMGVID_PROOF_INVALID', `image/video file proof: ${why}`);
  if (typeof json !== 'object' || json === null) throw bad('not an object');
  const p = json as Record<string, unknown>;
  const { request_id: requestId, n_leaves: nLeaves, index, path } = p;
  if (typeof requestId !== 'string') throw bad('request_id is not a string');
  if (typeof nLeaves !== 'number' || !Number.isSafeInteger(nLeaves) || nLeaves < 1) throw bad('n_leaves is not a positive integer');
  if (typeof index !== 'number' || !Number.isSafeInteger(index) || index < 0) throw bad('index is not a non-negative integer');
  if (!Array.isArray(path) || !path.every((x) => typeof x === 'string' && /^[0-9a-f]{64}$/.test(x))) throw bad('path is not a list of 64-hex hashes');
  return { requestId, nLeaves, index, path: path as string[] };
}

function rootHex(root: string | Uint8Array): string {
  if (typeof root !== 'string') return toHex(root);
  const h = root.startsWith('0x') ? root.slice(2) : root;
  return h.toLowerCase();
}

function resolveIvc4Frames(
  model: ImgvidModel,
  req: Pick<ImgvidRequest, 'steps'> & Partial<Pick<ImgvidRequest, 'frames' | 'width' | 'height'>>,
): number | undefined {
  if (req.frames !== undefined && req.frames !== null) {
    return req.frames;
  }
  const matching = model.specs.filter(
    (s) =>
      s.steps === req.steps &&
      (req.width === undefined || s.width === req.width) &&
      (req.height === undefined || s.height === req.height) &&
      typeof s.frames === 'number',
  );
  if (matching.length === 0) return undefined;
  const first = matching[0]!.frames!;
  return matching.every((s) => s.frames === first) ? first : undefined;
}

/**
 * Whether `file` is the file the request's root commits to, and the receipt body when it is (as
 * `check_file` returns it). Supports both `IVC1` (`steps*cps + steps + 2` leaves) and `IVC4`
 * (`profile === "ivc4"`, `steps*cps + 1 + chunks + 1` leaves with `"IVC4"` FILE leaf tag).
 * The proof must name the request, the request's leaf count and the FILE leaf's position; an
 * unregistered model is refused (SDK_LOCAL_IMGVID_REQUEST_INVALID). `root` is the 32-byte root on
 * chain, as bytes or hex (with or without 0x).
 */
export function checkImgvidDeliveredFile(p: {
  readonly registry: ImgvidRegistry;
  readonly request: Pick<ImgvidRequest, 'requestId' | 'model' | 'steps'> &
    Partial<Pick<ImgvidRequest, 'frames' | 'width' | 'height'>>;
  readonly root: string | Uint8Array;
  readonly file: Uint8Array;
  readonly proof: ImgvidFileProof;
}): { readonly ok: boolean; readonly receipt?: ImgvidFileReceipt } {
  const model = p.registry.models[p.request.model];
  if (model === undefined) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_IMGVID_REQUEST_INVALID', `image/video request: model ${p.request.model} not registered`, {
      details: { errors: [`model ${p.request.model} not registered`] },
    });
  }
  const fileSha = sha256(p.file);
  let n: number;
  let m: number;
  let leaf: Uint8Array;
  if (model.profile === 'ivc4') {
    const frames = resolveIvc4Frames(model, p.request);
    if (
      frames === undefined ||
      !Number.isSafeInteger(frames) ||
      frames < 1 ||
      (frames - 1) % 4 !== 0 ||
      !Number.isSafeInteger(p.request.steps) ||
      p.request.steps < 2 ||
      model.callsPerStep < 1
    ) {
      return { ok: false };
    }
    n = ivc4LeafCount(p.request.steps, model.callsPerStep, frames, model.bLat ?? DEFAULT_IVC4_B_LAT);
    m = n - 1;
    leaf = ivc4FileLeafHash(p.request.requestId, fileSha);
  } else {
    n = imgvidLeafCount(p.request.steps, model.callsPerStep);
    m = imgvidLeafPosition(IMGVID_LEAF.FILE, 0, p.request.steps, model.callsPerStep);
    leaf = imgvidLeafHash(IMGVID_LEAF.FILE, p.request.requestId, 0, fileSha);
  }
  if (p.proof.nLeaves !== n || p.proof.index !== m || p.proof.requestId !== p.request.requestId) return { ok: false };
  const r = imgvidRootFromPath(leaf, m, n, p.proof.path.map((x) => fromHex(x)));
  const want = rootHex(p.root);
  if (r === undefined || toHex(r) !== want) return { ok: false };
  return { ok: true, receipt: { requestId: p.request.requestId, root: want, fileSha256: toHex(fileSha), size: p.file.length } };
}

/**
 * checkImgvidDeliveredFile, throwing DATA_IMGVID_FILE_MISMATCH when the file is not the committed
 * one. With the gateway's `receipt`, also requires it to name this request, root, file hash and
 * size (DATA_IMGVID_RECEIPT_MISMATCH). Returns the receipt body.
 */
export function verifyImgvidDeliveredFile(p: Parameters<typeof checkImgvidDeliveredFile>[0] & { readonly receipt?: ImgvidFileReceipt }): ImgvidFileReceipt {
  const { ok, receipt } = checkImgvidDeliveredFile(p);
  if (!ok || receipt === undefined) {
    throw dataError('DATA_IMGVID_FILE_MISMATCH', `the delivered file of ${JSON.stringify(p.request.requestId)} is not the file its root on chain commits to`);
  }
  const g = p.receipt;
  if (g !== undefined) {
    const same = g.requestId === receipt.requestId && rootHex(g.root) === receipt.root && g.fileSha256.toLowerCase() === receipt.fileSha256 && g.size === receipt.size;
    if (!same) {
      throw new TrueOpenError('DATA', 'DATA_IMGVID_RECEIPT_MISMATCH', `the gateway receipt of ${JSON.stringify(p.request.requestId)} does not name this file and root`, {
        switchSource: true,
        category: 'data-corrupt',
        details: { receipt: g, expected: receipt },
      });
    }
  }
  return receipt;
}

const REQUIRED_TRANSCRIPT_KEYS = ['audio_sha256', 'language', 'model', 'segments', 'task', 'text'] as const;

function parseTranscriptSegmentCount(file: Uint8Array): number | undefined {
  if (file.length === 0) return undefined;
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(file);
  } catch {
    return undefined;
  }
  if (!isWellFormedUtf16(text)) return undefined;
  let parsed: unknown;
  try {
    parsed = parseStrictJson(file);
  } catch {
    return undefined;
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return undefined;
  const obj = parsed as Record<string, unknown>;
  const keys = Object.keys(obj);
  if (keys.length !== REQUIRED_TRANSCRIPT_KEYS.length) return undefined;
  for (const k of REQUIRED_TRANSCRIPT_KEYS) {
    if (!Object.prototype.hasOwnProperty.call(obj, k)) return undefined;
  }
  if (typeof obj['audio_sha256'] !== 'string' || !/^[0-9a-f]{64}$/.test(obj['audio_sha256'])) return undefined;
  if (typeof obj['language'] !== 'string' || obj['language'] === '') return undefined;
  if (typeof obj['model'] !== 'string' || obj['model'] === '') return undefined;
  if (obj['task'] !== 'transcribe' && obj['task'] !== 'translate') return undefined;
  if (typeof obj['text'] !== 'string') return undefined;
  const segments = obj['segments'];
  if (!Array.isArray(segments) || segments.length === 0) return undefined;
  for (const seg of segments) {
    if (typeof seg !== 'object' || seg === null || Array.isArray(seg)) return undefined;
  }
  return segments.length;
}

/**
 * Checks a delivered `SPEECH_TRANSCRIBE_V1` `.transcript.json` file against its on-chain `ASR1`
 * Merkle commitment root (`n = chunks + 2`, `FILE` leaf at `m = chunks + 1`).
 *
 * By default (`validateTranscriptJson !== false`), strictly validates the `.transcript.json` UTF-8
 * payload (exact 6 canonical keys, valid `audio_sha256`, non-empty `segments[]`) and cross-checks
 * `segments.length` against `chunks` (and optional `maxChunks`). Accepts either `proof`
 * (`ImgvidFileProof`) or raw `path` sibling hashes.
 */
export function checkAsrDeliveredFile(p: {
  readonly requestId: string;
  readonly root: string | Uint8Array;
  readonly file: Uint8Array;
  readonly proof?: ImgvidFileProof;
  readonly path?: readonly (string | Uint8Array)[];
  readonly chunks?: number;
  readonly maxChunks?: number;
  readonly validateTranscriptJson?: boolean;
}): { readonly ok: boolean; readonly chunks?: number; readonly receipt?: ImgvidFileReceipt } {
  if (!isWellFormedUtf16(p.requestId) || p.requestId === '') return { ok: false };
  const strictJson = p.validateTranscriptJson !== false;
  const segmentCount = strictJson ? parseTranscriptSegmentCount(p.file) : undefined;
  if (strictJson && segmentCount === undefined) return { ok: false };

  const k = p.chunks ?? segmentCount;
  if (k === undefined || !Number.isSafeInteger(k) || k < 1) return { ok: false };
  if (segmentCount !== undefined && segmentCount !== k) return { ok: false };
  if (p.maxChunks !== undefined && (!Number.isSafeInteger(p.maxChunks) || p.maxChunks < 1 || k > p.maxChunks)) {
    return { ok: false };
  }

  const n = asr1LeafCount(k);
  const m = n - 1;
  let siblings: Uint8Array[];
  if (p.proof !== undefined) {
    if (p.proof.requestId !== p.requestId || p.proof.nLeaves !== n || p.proof.index !== m) {
      return { ok: false };
    }
    try {
      siblings = p.proof.path.map((x) => fromHex(x));
    } catch {
      return { ok: false };
    }
  } else if (p.path !== undefined) {
    try {
      siblings = p.path.map((x) => (typeof x === 'string' ? fromHex(x) : x));
    } catch {
      return { ok: false };
    }
  } else {
    return { ok: false };
  }

  if (siblings.some((s) => s.length !== 32)) return { ok: false };
  const fileSha = sha256(p.file);
  const leaf = asr1FileLeafHash(p.requestId, fileSha);
  const r = imgvidRootFromPath(leaf, m, n, siblings);
  const want = rootHex(p.root);
  if (r === undefined || toHex(r) !== want) return { ok: false };
  return {
    ok: true,
    chunks: k,
    receipt: { requestId: p.requestId, root: want, fileSha256: toHex(fileSha), size: p.file.length },
  };
}

/**
 * `checkAsrDeliveredFile`, throwing `DATA_ASR_FILE_MISMATCH` when the delivered `.transcript.json`
 * does not match the committed `ASR1` anchor root (and `DATA_ASR_RECEIPT_MISMATCH` if `receipt` disagrees).
 */
export function verifyAsrDeliveredFile(
  p: Parameters<typeof checkAsrDeliveredFile>[0] & { readonly receipt?: ImgvidFileReceipt },
): { readonly chunks: number; readonly receipt: ImgvidFileReceipt } {
  const { ok, chunks, receipt } = checkAsrDeliveredFile(p);
  if (!ok || chunks === undefined || receipt === undefined) {
    throw dataError(
      'DATA_ASR_FILE_MISMATCH',
      `the delivered transcript of ${JSON.stringify(p.requestId)} is not the file its ASR1 root on chain commits to`,
    );
  }
  const g = p.receipt;
  if (g !== undefined) {
    const same =
      g.requestId === receipt.requestId &&
      rootHex(g.root) === receipt.root &&
      g.fileSha256.toLowerCase() === receipt.fileSha256 &&
      g.size === receipt.size;
    if (!same) {
      throw new TrueOpenError(
        'DATA',
        'DATA_ASR_RECEIPT_MISMATCH',
        `the gateway receipt of ${JSON.stringify(p.requestId)} does not name this transcript and root`,
        {
          switchSource: true,
          category: 'data-corrupt',
          details: { receipt: g, expected: receipt },
        },
      );
    }
  }
  return { chunks, receipt };
}
