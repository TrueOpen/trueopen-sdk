import { sha256 } from '../codec/hash';
import { TrueOpenError, dataError } from '../errors/errors';
import { fromHex, toHex } from '../util/bytes';
import { IMGVID_LEAF, imgvidLeafCount, imgvidLeafHash, imgvidLeafPosition, imgvidRootFromPath } from './merkle';
import type { ImgvidRegistry, ImgvidRequest } from './request';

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

/**
 * Whether `file` is the file the request's root commits to, and the receipt body when it is (as
 * `check_file` returns it). The proof must name the request, the request's leaf count and the
 * FILE leaf's position; the leaf count follows from the registration's calls per step, so an
 * unregistered model is refused (SDK_LOCAL_IMGVID_REQUEST_INVALID). `root` is the 32-byte root on
 * chain, as bytes or hex (with or without 0x).
 */
export function checkImgvidDeliveredFile(p: {
  readonly registry: ImgvidRegistry;
  readonly request: Pick<ImgvidRequest, 'requestId' | 'model' | 'steps'>;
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
  const n = imgvidLeafCount(p.request.steps, model.callsPerStep);
  const m = imgvidLeafPosition(IMGVID_LEAF.FILE, 0, p.request.steps, model.callsPerStep);
  if (p.proof.nLeaves !== n || p.proof.index !== m || p.proof.requestId !== p.request.requestId) return { ok: false };
  const fileSha = sha256(p.file);
  const leaf = imgvidLeafHash(IMGVID_LEAF.FILE, p.request.requestId, 0, fileSha);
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
