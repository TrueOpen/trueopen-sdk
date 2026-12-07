import { sha256 } from '../codec/hash';
import { TrueOpenError } from '../errors/errors';
import { toHex } from '../util/bytes';

/**
 * LoRA files in image orders (wire docs/ANCHOR_DIFFUSION_LORA_V1.md). An entry whose `order_input`
 * carries a `lora` block (form `imgvid-lora-v1`) takes a sixth input member `loras`: a list of
 * `{sha256, scale_milli}`, the SHA-256 of a canonical LoRA file (safetensors-lora-v1) and its
 * strength in thousandths. The array order is the application order and is never sorted. Each spec
 * of such an entry says how many LoRAs an order for it takes (`loras`); specs are still selected by
 * W alone. The files themselves are never in the input: they are uploaded once (through the
 * platform API, which converts them to the canonical form) to the Task Builders' LoRA store.
 */

export const IMGVID_LORA_FORM = 'imgvid-lora-v1';
export const IMGVID_LORA_FILE_FORMAT = 'safetensors-lora-v1';

/** An entry's `order_input.lora` block. */
export interface ImgvidLoraForm {
  readonly form: typeof IMGVID_LORA_FORM;
  /** The most LoRAs one order may name. */
  readonly maxLoras: number;
  /** The accepted strength range in thousandths, both ends included. */
  readonly scaleMilliMin: number;
  readonly scaleMilliMax: number;
  /** How the files are applied (fuse-fp32-gpu-v1); part of the entry, so of the model id. */
  readonly apply: string;
  /** The accepted file (section 3). */
  readonly file: {
    readonly format: typeof IMGVID_LORA_FILE_FORMAT;
    readonly maxBytes: number;
    readonly maxRank: number;
    readonly dtypes: readonly string[];
    /** Tensor name prefix: `transformer` or `unet`. */
    readonly component: string;
    /** Layer name -> [out, in] of the Linear layers a LoRA may change. */
    readonly targets: Readonly<Record<string, readonly [number, number]>>;
  };
}

/** One LoRA of an order: the canonical file's SHA-256 (64 lowercase hex) and its strength x 1000. */
export interface ImgvidLora {
  readonly sha256: string;
  readonly scaleMilli: number;
}

/** The LoRA rules of the input (section 2), in the order a reader applies them, after the reference images. */
export type ImgvidLoraRejection = 'lora_hash_format' | 'lora_scale_range' | 'lora_duplicate' | 'lora_count';

const bad = (why: string): TrueOpenError =>
  new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_IMGVID_REGISTRY_INVALID', `image/video registry: ${why}`);

const posInt = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v > 0;

/** Reads an entry's order_input.lora block (undefined when the entry has none). */
export function imgvidLoraFormFromJson(raw: unknown, where: string): ImgvidLoraForm | undefined {
  if (raw === undefined || raw === null) return undefined;
  if (typeof raw !== 'object' || Array.isArray(raw)) throw bad(`${where}.lora is not an object`);
  const o = raw as Record<string, unknown>;
  if (o['form'] !== IMGVID_LORA_FORM) throw bad(`${where}.lora.form ${JSON.stringify(o['form'])} is not supported`);
  const smin = o['scale_milli_min'];
  const smax = o['scale_milli_max'];
  if (!posInt(o['max_loras']) || !posInt(smin) || !posInt(smax) || smax < smin) throw bad(`${where}.lora limits are malformed`);
  if (typeof o['apply'] !== 'string' || o['apply'] === '') throw bad(`${where}.lora.apply is not a string`);
  const f = o['file'] as Record<string, unknown> | undefined;
  if (typeof f !== 'object' || f === null || f['format'] !== IMGVID_LORA_FILE_FORMAT || !posInt(f['max_bytes']) || !posInt(f['max_rank']) ||
      !Array.isArray(f['dtypes']) || !f['dtypes'].every((d) => typeof d === 'string') || typeof f['component'] !== 'string') {
    throw bad(`${where}.lora.file is malformed`);
  }
  const t = f['targets'];
  // A registry not yet filled at registration has null targets; such an entry takes no LoRA file yet.
  const targets: Record<string, readonly [number, number]> = {};
  if (t !== null && t !== undefined) {
    if (typeof t !== 'object' || Array.isArray(t)) throw bad(`${where}.lora.file.targets is not an object`);
    for (const [k, v] of Object.entries(t as Record<string, unknown>)) {
      if (!Array.isArray(v) || v.length !== 2 || !posInt(v[0]) || !posInt(v[1])) throw bad(`${where}.lora.file.targets.${k} is not [out, in]`);
      targets[k] = [v[0], v[1]];
    }
  }
  return {
    form: IMGVID_LORA_FORM,
    maxLoras: o['max_loras'] as number,
    scaleMilliMin: smin,
    scaleMilliMax: smax,
    apply: o['apply'],
    file: {
      format: IMGVID_LORA_FILE_FORMAT,
      maxBytes: f['max_bytes'] as number,
      maxRank: f['max_rank'] as number,
      dtypes: f['dtypes'] as string[],
      component: f['component'],
      targets,
    },
  };
}

const HEX64 = /^[0-9a-f]{64}$/;

/**
 * Whether `loras` has the input's type: an array of objects with exactly `sha256` (a string) and
 * `scaleMilli` (an integer). Anything else is the reader's `wrong_type`.
 */
export function imgvidLorasWellTyped(loras: unknown): loras is readonly ImgvidLora[] {
  return Array.isArray(loras) && loras.every((x) => {
    if (typeof x !== 'object' || x === null || Array.isArray(x)) return false;
    const keys = Object.keys(x);
    const o = x as Record<string, unknown>;
    return keys.length === 2 && keys.includes('sha256') && keys.includes('scaleMilli') && typeof o['sha256'] === 'string' &&
      typeof o['scaleMilli'] === 'number' && Number.isInteger(o['scaleMilli']);
  });
}

/**
 * The first LoRA rule a well-typed list breaks (section 2 step 3), each over the whole list:
 * hash format, strength range, duplicate file, count. Undefined when it passes.
 */
export function imgvidLoraRejection(loras: readonly ImgvidLora[], form: ImgvidLoraForm): ImgvidLoraRejection | undefined {
  if (!loras.every((x) => HEX64.test(x.sha256))) return 'lora_hash_format';
  if (!loras.every((x) => x.scaleMilli >= form.scaleMilliMin && x.scaleMilli <= form.scaleMilliMax)) return 'lora_scale_range';
  if (new Set(loras.map((x) => x.sha256)).size !== loras.length) return 'lora_duplicate';
  if (loras.length > form.maxLoras) return 'lora_count';
  return undefined;
}

/**
 * The `loras` member's value in the SDK's compact form: the caller's order kept, each element's
 * members sorted (`scale_milli`, `sha256`). Only for a list that passed the rules.
 */
export function imgvidLorasJson(loras: readonly ImgvidLora[]): string {
  return `[${loras.map((x) => `{"scale_milli":${x.scaleMilli},"sha256":"${x.sha256}"}`).join(',')}]`;
}

/** The name of a canonical LoRA file: its SHA-256, 64 lowercase hex. Upload first; this does not check the format. */
export function imgvidLoraSha256(file: Uint8Array): string {
  return toHex(sha256(file));
}

/** A LoRA store's meta record (`GET /v1/loras/{sha256}/meta`). */
export interface ImgvidLoraStoreMeta {
  readonly sha256: string;
  readonly size: number;
  /** Registration hashes (model ids, 64 hex) the uploaders checked the file against. */
  readonly checked: readonly string[];
}

/** A LoRA as the platform API answers `POST /v1/loras`. */
export interface ImgvidUploadedLora {
  /** The canonical file's SHA-256: what orders name. */
  readonly id: string;
  readonly object: 'lora';
  readonly bytes: number;
  readonly model: string;
  readonly layers: number;
  readonly ranks: readonly number[];
  readonly created_at: number;
}

/**
 * Uploads a LoRA file through the platform API (`POST <apiBaseUrl>/loras`, multipart): the API
 * converts it to the canonical form, checks it against the model's LoRA entry and puts it in the
 * Task Builders' store. `consent` states the uploader has the right to use the file (a LoRA can
 * reproduce a person's likeness). `textEncoder: 'drop'` leaves text-encoder layers out instead of
 * refusing the file. Returns the API's answer, whose `id` is the SHA-256 orders name. A refusal is
 * SDK_LOCAL_LORA_UPLOAD_FAILED with the API's error in `details`.
 */
export async function uploadImgvidLora(p: {
  /** The API base URL including `/v1`, e.g. https://api.example.com/v1. */
  readonly apiBaseUrl: string;
  readonly apiKey: string;
  /** The API model the LoRA is for. */
  readonly model: string;
  readonly file: Uint8Array;
  readonly filename?: string;
  readonly consent: true;
  readonly textEncoder?: 'reject' | 'drop';
  readonly name?: string;
  readonly fetch?: typeof fetch;
  readonly signal?: AbortSignal;
}): Promise<ImgvidUploadedLora> {
  const form = new FormData();
  form.append('model', p.model);
  form.append('consent', p.consent === true ? 'true' : 'false');
  if (p.textEncoder !== undefined) form.append('text_encoder', p.textEncoder);
  if (p.name !== undefined) form.append('name', p.name);
  form.append('file', new Blob([p.file as Uint8Array<ArrayBuffer>], { type: 'application/octet-stream' }), p.filename ?? 'lora.safetensors');
  const f = p.fetch ?? fetch;
  const res = await f(`${p.apiBaseUrl.replace(/\/+$/, '')}/loras`, {
    method: 'POST',
    headers: { authorization: `Bearer ${p.apiKey}` },
    body: form,
    ...(p.signal !== undefined ? { signal: p.signal } : {}),
  });
  const body = (await res.json().catch(() => null)) as Record<string, unknown> | null;
  if (!res.ok || body === null || typeof body['id'] !== 'string') {
    const err = (body?.['error'] ?? null) as Record<string, unknown> | null;
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_LORA_UPLOAD_FAILED',
      `LoRA upload: HTTP ${res.status}${typeof err?.['message'] === 'string' ? `: ${err['message']}` : ''}`,
      { details: { status: res.status, error: err }, category: res.status >= 500 || res.status === 429 ? 'capacity' : 'invalid' });
  }
  return body as unknown as ImgvidUploadedLora;
}
