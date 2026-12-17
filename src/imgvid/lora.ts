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
  /**
   * `allow_default_scale` (P1): an order's LoRA may leave out scale_milli, which then is the
   * registered whitelist item's default_scale_milli. A P1 entry allows it without the flag.
   */
  readonly allowDefaultScale?: boolean;
  /** How the files are applied (fuse-fp32-gpu-v1, peft-isolated-per-order); part of the entry, so of the model id. */
  readonly apply: string;
  /**
   * The accepted file (section 3). An entry whose LoRAs are a registered whitelist (P1) may leave
   * out max_rank, dtypes and component: the files are registered, not uploaded.
   */
  readonly file: {
    readonly format: typeof IMGVID_LORA_FILE_FORMAT;
    readonly maxBytes: number;
    readonly maxRank?: number;
    readonly dtypes?: readonly string[];
    /** Tensor name prefix: `transformer` or `unet`. */
    readonly component?: string;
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
  const ads = o['allow_default_scale'];
  if (ads !== undefined && ads !== null && typeof ads !== 'boolean') throw bad(`${where}.lora.allow_default_scale is not a boolean`);
  const f = o['file'] as Record<string, unknown> | undefined;
  if (typeof f !== 'object' || f === null || f['format'] !== IMGVID_LORA_FILE_FORMAT || !posInt(f['max_bytes']) ||
      (f['max_rank'] !== undefined && !posInt(f['max_rank'])) ||
      (f['dtypes'] !== undefined && (!Array.isArray(f['dtypes']) || !f['dtypes'].every((d) => typeof d === 'string'))) ||
      (f['component'] !== undefined && typeof f['component'] !== 'string')) {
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
    ...(typeof ads === 'boolean' ? { allowDefaultScale: ads } : {}),
    apply: o['apply'],
    file: {
      format: IMGVID_LORA_FILE_FORMAT,
      maxBytes: f['max_bytes'] as number,
      ...(f['max_rank'] !== undefined ? { maxRank: f['max_rank'] as number } : {}),
      ...(f['dtypes'] !== undefined ? { dtypes: f['dtypes'] as string[] } : {}),
      ...(f['component'] !== undefined ? { component: f['component'] as string } : {}),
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

/**
 * One item of a registry entry's `lora_whitelist` (or `registered_lora_whitelist`), the LoRAs a
 * P1 entry's orders may name: registered files the Worker and the panel hold, picked by SHA-256.
 */
export interface ImgvidLoraWhitelistItem {
  /** 64 lowercase hex. */
  readonly sha256: string;
  readonly loraId?: string;
  /** The strength an order that leaves out scale_milli gets. */
  readonly defaultScaleMilli?: number;
  /** The largest strength an order may give (0 or absent: no own limit). */
  readonly maxScaleMilli?: number;
  /** Entry names / worker models the LoRA is for (absent or empty: any). */
  readonly compatibleModels?: readonly string[];
}

/** A LoRA an order asks for: a whitelist item by `loraId` or by `sha256`, with an optional strength. */
export interface ImgvidLoraChoice {
  readonly sha256?: string;
  readonly loraId?: string;
  /** Strength x 1000; absent: the whitelist item's default_scale_milli. */
  readonly scaleMilli?: number;
}

/** Why a LoRA is refused against the entry's whitelist (cortex `Entry.ResolveAndValidateOrderLora`). */
export type ImgvidLoraWhitelistRejection =
  | 'lora_hash_format'
  | 'lora_not_whitelisted'
  | 'lora_model_incompatible'
  | 'lora_default_scale_missing'
  | 'lora_weight_exceeds_max'
  | 'lora_scale_range';

function whitelistBad(why: string): TrueOpenError {
  return bad(why);
}

const intOr = (v: unknown, where: string): number | undefined => {
  if (v === undefined || v === null) return undefined;
  if (typeof v !== 'number' || !Number.isSafeInteger(v)) throw whitelistBad(`${where} is not an integer`);
  return v;
};

function whitelistItemFromJson(raw: unknown, key: string | undefined, where: string): ImgvidLoraWhitelistItem {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) throw whitelistBad(`${where} is not an object`);
  const o = raw as Record<string, unknown>;
  let sha = typeof o['sha256'] === 'string' ? o['sha256'].trim().toLowerCase() : '';
  let loraId = typeof o['lora_id'] === 'string' ? o['lora_id'].trim() : '';
  if (o['sha256'] !== undefined && typeof o['sha256'] !== 'string') throw whitelistBad(`${where}.sha256 is not a string`);
  if (o['lora_id'] !== undefined && typeof o['lora_id'] !== 'string') throw whitelistBad(`${where}.lora_id is not a string`);
  // An object keyed by sha256 or lora_id (cortex EntryLoraWhitelist.UnmarshalJSON)
  if (key !== undefined) {
    const k = key.trim();
    if (sha === '' && HEX64.test(k.toLowerCase())) sha = k.toLowerCase();
    else if (loraId === '') loraId = k;
  }
  const cm = o['compatible_models'];
  if (cm !== undefined && cm !== null && (!Array.isArray(cm) || !cm.every((x) => typeof x === 'string'))) throw whitelistBad(`${where}.compatible_models is not a list of strings`);
  const def = intOr(o['default_scale_milli'], `${where}.default_scale_milli`);
  const max = intOr(o['max_scale_milli'], `${where}.max_scale_milli`);
  return {
    sha256: sha,
    ...(loraId !== '' ? { loraId } : {}),
    ...(def !== undefined ? { defaultScaleMilli: def } : {}),
    ...(max !== undefined ? { maxScaleMilli: max } : {}),
    ...(Array.isArray(cm) ? { compatibleModels: cm as string[] } : {}),
  };
}

/**
 * Reads an entry's `lora_whitelist` (else `registered_lora_whitelist`): a list of items, or an
 * object keyed by sha256 or lora_id. Undefined when the entry declares neither (an empty list is a
 * whitelist that admits nothing).
 */
export function imgvidLoraWhitelistFromJson(entry: Record<string, unknown>, where: string): readonly ImgvidLoraWhitelistItem[] | undefined {
  const pick = entry['lora_whitelist'] ?? entry['registered_lora_whitelist'];
  const key = entry['lora_whitelist'] !== undefined && entry['lora_whitelist'] !== null ? 'lora_whitelist' : 'registered_lora_whitelist';
  if (pick === undefined || pick === null) return undefined;
  if (Array.isArray(pick)) return pick.map((x, i) => whitelistItemFromJson(x, undefined, `${where}.${key}[${i}]`));
  if (typeof pick === 'object') return Object.entries(pick as Record<string, unknown>).map(([k, v]) => whitelistItemFromJson(v, k, `${where}.${key}.${k}`));
  throw whitelistBad(`${where}.${key} must be a list or an object`);
}

/**
 * The strength an order's LoRA is applied with, checked against the entry's whitelist exactly as
 * cortex `Entry.ResolveAndValidateOrderLora` does (the Worker and the panel do the same): the
 * hash must be a whitelist item, compatible with the entry name or its worker model, a left-out
 * strength (undefined; a given 0 or negative strength is refused as lora_scale_range, not
 * defaulted) is the item's default, and the strength must be positive, at most the item's
 * max_scale_milli and inside the lora block's range. Without a whitelist a strength must be given.
 */
export function imgvidResolveWhitelistLora(
  p: {
    readonly whitelist?: readonly ImgvidLoraWhitelistItem[] | undefined;
    readonly lora?: Pick<ImgvidLoraForm, 'scaleMilliMin' | 'scaleMilliMax'> | undefined;
    readonly modelNames: readonly string[];
  },
  sha256: string,
  scaleMilli: number | undefined,
): { readonly scaleMilli: number } | { readonly reason: ImgvidLoraWhitelistRejection } {
  const sha = sha256.trim().toLowerCase();
  if (!HEX64.test(sha)) return { reason: 'lora_hash_format' };
  // Only a left-out strength takes the default: a given one, 0 or negative included, is the caller's and is checked as given
  if (scaleMilli !== undefined && scaleMilli <= 0) return { reason: 'lora_scale_range' };
  let scale = scaleMilli ?? 0;
  if (p.whitelist !== undefined) {
    const item = p.whitelist.find((x) => x.sha256 === sha);
    if (item === undefined) return { reason: 'lora_not_whitelisted' };
    const names = p.modelNames.map((m) => m.trim()).filter((m) => m !== '');
    if ((item.compatibleModels?.length ?? 0) > 0 && names.length > 0 && !item.compatibleModels!.some((a) => names.includes(a.trim()))) {
      return { reason: 'lora_model_incompatible' };
    }
    if (scale === 0) {
      if ((item.defaultScaleMilli ?? 0) <= 0) return { reason: 'lora_default_scale_missing' };
      scale = item.defaultScaleMilli!;
    }
    if (scale <= 0) return { reason: 'lora_scale_range' };
    if ((item.maxScaleMilli ?? 0) > 0 && scale > item.maxScaleMilli!) return { reason: 'lora_weight_exceeds_max' };
  } else if (scale <= 0) {
    return { reason: 'lora_default_scale_missing' };
  }
  if (p.lora !== undefined) {
    if (p.lora.scaleMilliMin > 0 && scale < p.lora.scaleMilliMin) return { reason: 'lora_scale_range' };
    if (p.lora.scaleMilliMax > 0 && scale > p.lora.scaleMilliMax) return { reason: 'lora_scale_range' };
  }
  return { scaleMilli: scale };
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
