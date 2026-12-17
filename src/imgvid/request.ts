import { TrueOpenError } from '../errors/errors';
import { checkImgvidReferencePng, imgvidBase64Decode, imgvidOrderInputFormFromJson, imgvidOrderInputIsP1 } from './reference';
import type { ImgvidOrderInputForm } from './reference';
import { imgvidLorasWellTyped, imgvidLoraWhitelistFromJson, imgvidResolveWhitelistLora } from './lora';
import type { ImgvidLora, ImgvidLoraWhitelistItem } from './lora';

/**
 * Image/video generation requests (TrueOpen/imgvid-check): the request parameters and the checks
 * `ivc/registry.py` `check_request` makes against the model registration. A request outside the
 * registration cannot be verified (the verifiers' layout and bit-exact recomputation follow from
 * it), so the SDK refuses it before anything is sent.
 */

/** One registered size of a model: width, height, frames (null for an image), steps, batch cap. */
export interface ImgvidSpec {
  readonly width: number;
  readonly height: number;
  readonly frames: number | null;
  readonly steps: number;
  readonly batchCap: number;
  /**
   * The spec's work units W (`work_units`): batch-1 time on the registered GPU from generation to
   * the encoded file, 1 W = 10 ms. ADR-0046: the order's max_output_tokens is W. Absent on a spec
   * that is registered but not open.
   */
  readonly workUnits?: number;
  /** How many reference images an order for this spec takes (`references`); absent means 0. */
  readonly references?: number;
  /** How many LoRAs an order for this spec takes (`loras`, wire ANCHOR_DIFFUSION_LORA_V1); absent means 0. */
  readonly loras?: number;
  /**
   * How many images one order for this spec makes (`n`, P1 / cortex Request.N); absent means 1. With
   * n > 1 the Worker delivers one `trueopen.mm7.multi_png.v1` JSON file (media type
   * application/json) holding the n PNGs, not a single PNG.
   */
  readonly n?: number;
}

/** A model of the registration, as far as a client needs it. */
export interface ImgvidModel {
  readonly kind: 'image' | 'video';
  /** Denoiser calls per step (fixes the number of leaves of the commitment). */
  readonly callsPerStep: number;
  readonly specs: readonly ImgvidSpec[];
  /** The entry's order_input block (reference images, guidance range); absent for the base input. */
  readonly orderInput?: ImgvidOrderInputForm;
  /** Optional profile tag on the registry entry (e.g. "ivc4" for distilled chunked-3D-VAE video). */
  readonly profile?: string;
  /** Optional classifier-free guidance rule on the registry entry (e.g. "none" for CFG-free distilled models). */
  readonly cfgRule?: string;
  /** Optional ivc4 target latent block size (`b_lat`, defaults to 2 when `profile === "ivc4"`). */
  readonly bLat?: number;
  /** Optional ivc4 causal warmup latent window (`w_warmup`, defaults to 2 when `profile === "ivc4"`). */
  readonly wWarmup?: number;
  /** Optional entry-level minimum guidance_milli (e.g. 1000 for ivc4 / cfg_rule="none"). */
  readonly guidanceMilliMin?: number;
  /** Optional entry-level maximum guidance_milli (e.g. 20000 for ivc4 / cfg_rule="none"). */
  readonly guidanceMilliMax?: number;
  /** H(env_class_id, model section), when known. */
  readonly modelId?: string;
  /** The entry's `worker_model` (P1), which a whitelist item's compatible_models may name. */
  readonly workerModel?: string;
  /**
   * The entry's registered LoRA whitelist (`lora_whitelist`, P1): an order's LoRAs must be items
   * of it, and a left-out strength is the item's default. Absent when the entry declares none.
   */
  readonly loraWhitelist?: readonly ImgvidLoraWhitelistItem[];
}

/** Alias of ImgvidModel for callers referring to a registry model entry. */
export type ImgvidRegistryModel = ImgvidModel;

/** Effective guidance_milli bounds of a model or custom guidance bounds option. */
export function imgvidModelGuidanceMilliBounds(
  model?:
    | Pick<ImgvidModel, 'orderInput' | 'profile' | 'cfgRule' | 'guidanceMilliMin' | 'guidanceMilliMax'>
    | {
        readonly guidanceMilliMin?: number;
        readonly guidanceMilliMax?: number;
        readonly profile?: string;
        readonly cfgRule?: string;
      },
): { readonly min: number; readonly max: number; readonly custom: boolean } {
  if (model !== undefined && 'orderInput' in model && model.orderInput !== undefined) {
    return { min: model.orderInput.guidanceMilliMin, max: model.orderInput.guidanceMilliMax, custom: true };
  }
  const distilled = model !== undefined && (model.profile === 'ivc4' || model.cfgRule === 'none');
  if (model !== undefined && (distilled || model.guidanceMilliMin !== undefined || model.guidanceMilliMax !== undefined)) {
    const min = model.guidanceMilliMin ?? (distilled ? 1000 : 1001);
    const max = model.guidanceMilliMax ?? 20000;
    return { min, max, custom: true };
  }
  return { min: 1001, max: 20000, custom: false };
}

/** The registration subset a client reads: the environment class and its models. */
export interface ImgvidRegistry {
  readonly envClassId: string;
  readonly models: Readonly<Record<string, ImgvidModel>>;
}

/** The request parameters (snake_case on the wire: request_id, negative_prompt). */
export interface ImgvidRequest {
  readonly requestId: string;
  readonly model: string;
  readonly prompt: string;
  /** Null when not given; the Worker passes it as an empty string. */
  readonly negativePrompt: string | null;
  /** An integer in [0, 2^63). A bigint, since it can exceed the JavaScript safe range. */
  readonly seed: bigint;
  readonly steps: number;
  readonly width: number;
  readonly height: number;
  /** Null for an image. */
  readonly frames: number | null;
  /** In (1, 20] for the base input; in the entry's order_input range otherwise (1 for a guidance-distilled model). */
  readonly guidance: number;
  /** Base64 PNG reference images, for an entry with an order_input block ([] for text to image). */
  readonly referenceImages?: readonly string[];
  /** The order's LoRAs in application order, for an entry with an order_input.lora block. */
  readonly loras?: readonly ImgvidLora[];
  /**
   * Images per order, present only when the spec's n is above 1 (cortex AssembleRequest sets
   * Request.N from spec.N and its MarshalJSON writes "n" only when N > 1).
   */
  readonly n?: number;
}

const SEED_LIMIT = 1n << 63n;

function malformed(why: string): TrueOpenError {
  return new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_IMGVID_REGISTRY_INVALID', `image/video registry: ${why}`);
}

function positiveInt(o: Record<string, unknown>, key: string, where: string): number {
  const v = o[key];
  if (typeof v !== 'number' || !Number.isSafeInteger(v) || v < 1) throw malformed(`${where}.${key} is not a positive integer`);
  return v;
}

function int(o: Record<string, unknown>, key: string, where: string): number {
  const v = o[key];
  if (typeof v !== 'number' || !Number.isSafeInteger(v) || v < 0) throw malformed(`${where}.${key} is not a non-negative integer`);
  return v;
}

/**
 * Reads the registration (`registry.json` of imgvid-check, format `ivc-registry-1`, or the same
 * fields as registered on chain): `env_class_id`, `model_ids` and per model `kind`,
 * `calls_per_step` and `specs[]`.
 */
export function imgvidRegistryFromJson(json: unknown): ImgvidRegistry {
  if (typeof json !== 'object' || json === null) throw malformed('not an object');
  const r = json as Record<string, unknown>;
  if (r['format'] !== 'ivc-registry-1') throw malformed(`format ${JSON.stringify(r['format'])} is not ivc-registry-1`);
  const envClassId = r['env_class_id'];
  if (typeof envClassId !== 'string' || !/^[0-9a-f]{64}$/.test(envClassId)) throw malformed('env_class_id is not 64 lowercase hex');
  const modelsRaw = r['models'];
  if (typeof modelsRaw !== 'object' || modelsRaw === null) throw malformed('models is not an object');
  const ids = (typeof r['model_ids'] === 'object' && r['model_ids'] !== null ? r['model_ids'] : {}) as Record<string, unknown>;
  const models: Record<string, ImgvidModel> = {};
  for (const [name, raw] of Object.entries(modelsRaw as Record<string, unknown>)) {
    if (typeof raw !== 'object' || raw === null) throw malformed(`models.${name} is not an object`);
    const m = raw as Record<string, unknown>;
    const kind = m['kind'];
    // A speech entry (wire docs/ANCHOR_SPEECH_GENERATION_V1.md) has no size specs; it is read by
    // speechModelForRegistration and is not an image/video model.
    if (kind === 'speech') continue;
    if (kind !== 'image' && kind !== 'video') throw malformed(`models.${name}.kind is not image or video`);
    const specsRaw = m['specs'];
    if (!Array.isArray(specsRaw) || specsRaw.length === 0) throw malformed(`models.${name}.specs is not a non-empty list`);
    const specs = specsRaw.map((sr, i): ImgvidSpec => {
      if (typeof sr !== 'object' || sr === null) throw malformed(`models.${name}.specs[${i}] is not an object`);
      const s = sr as Record<string, unknown>;
      const where = `models.${name}.specs[${i}]`;
      const frames = s['frames'];
      if (frames !== null && frames !== undefined && (typeof frames !== 'number' || !Number.isSafeInteger(frames) || frames < 1)) {
        throw malformed(`${where}.frames is not null or a positive integer`);
      }
      const w = s['work_units'];
      if (w !== undefined && w !== null && (typeof w !== 'number' || !Number.isSafeInteger(w) || w < 1)) {
        throw malformed(`${where}.work_units is not null or a positive integer`);
      }
      return {
        width: int(s, 'width', where),
        height: int(s, 'height', where),
        frames: frames === undefined ? null : (frames as number | null),
        steps: int(s, 'steps', where),
        batchCap: int(s, 'batch_cap', where),
        ...(typeof w === 'number' ? { workUnits: w } : {}),
        ...(s['references'] === undefined || s['references'] === null ? {} : { references: int(s, 'references', where) }),
        ...(s['loras'] === undefined || s['loras'] === null ? {} : { loras: int(s, 'loras', where) }),
        ...(s['n'] === undefined || s['n'] === null ? {} : { n: int(s, 'n', where) }),
      };
    });
    const modelId = ids[name];
    const whereModel = `models.${name}`;
    const rawProfile = m['profile'];
    if (rawProfile !== undefined && rawProfile !== null && (typeof rawProfile !== 'string' || rawProfile === '')) {
      throw malformed(`${whereModel}.profile is not a non-empty string`);
    }
    const profile = typeof rawProfile === 'string' ? rawProfile : undefined;
    const rawCfgRule = m['cfg_rule'];
    if (rawCfgRule !== undefined && rawCfgRule !== null && (typeof rawCfgRule !== 'string' || rawCfgRule === '')) {
      throw malformed(`${whereModel}.cfg_rule is not a non-empty string`);
    }
    const cfgRule = typeof rawCfgRule === 'string' ? rawCfgRule : undefined;
    const bLat =
      m['b_lat'] !== undefined && m['b_lat'] !== null
        ? positiveInt(m, 'b_lat', whereModel)
        : profile === 'ivc4'
          ? 2
          : undefined;
    const wWarmup =
      m['w_warmup'] !== undefined && m['w_warmup'] !== null
        ? positiveInt(m, 'w_warmup', whereModel)
        : profile === 'ivc4'
          ? 2
          : undefined;
    const explicitMin =
      m['guidance_milli_min'] !== undefined && m['guidance_milli_min'] !== null
        ? positiveInt(m, 'guidance_milli_min', whereModel)
        : undefined;
    const explicitMax =
      m['guidance_milli_max'] !== undefined && m['guidance_milli_max'] !== null
        ? positiveInt(m, 'guidance_milli_max', whereModel)
        : undefined;
    const distilled = profile === 'ivc4' || cfgRule === 'none';
    const hasTopGuidance = distilled || explicitMin !== undefined || explicitMax !== undefined;
    const guidanceMilliMin = hasTopGuidance ? (explicitMin ?? (distilled ? 1000 : 1001)) : undefined;
    const guidanceMilliMax = hasTopGuidance ? (explicitMax ?? 20000) : undefined;
    if (guidanceMilliMin !== undefined && guidanceMilliMax !== undefined && guidanceMilliMax < guidanceMilliMin) {
      throw malformed(`${whereModel}.guidance_milli_max (${guidanceMilliMax}) < guidance_milli_min (${guidanceMilliMin})`);
    }
    const orderInput = imgvidOrderInputFormFromJson(m['order_input'], whereModel);
    const rawWorkerModel = m['worker_model'];
    if (rawWorkerModel !== undefined && rawWorkerModel !== null && typeof rawWorkerModel !== 'string') {
      throw malformed(`${whereModel}.worker_model is not a string`);
    }
    const workerModel = typeof rawWorkerModel === 'string' && rawWorkerModel.trim() !== '' ? rawWorkerModel.trim() : undefined;
    const loraWhitelist = imgvidLoraWhitelistFromJson(m, whereModel);
    if (orderInput === undefined && specs.some((sp) => (sp.references ?? 0) > 0)) throw malformed(`models.${name} has references without order_input`);
    if (orderInput?.lora === undefined && specs.some((sp) => (sp.loras ?? 0) > 0)) throw malformed(`models.${name} has loras without order_input.lora`);
    models[name] = {
      kind,
      callsPerStep: int(m, 'calls_per_step', whereModel),
      specs,
      ...(orderInput !== undefined ? { orderInput } : {}),
      ...(profile !== undefined ? { profile } : {}),
      ...(cfgRule !== undefined ? { cfgRule } : {}),
      ...(bLat !== undefined ? { bLat } : {}),
      ...(wWarmup !== undefined ? { wWarmup } : {}),
      ...(guidanceMilliMin !== undefined ? { guidanceMilliMin } : {}),
      ...(guidanceMilliMax !== undefined ? { guidanceMilliMax } : {}),
      ...(typeof modelId === 'string' ? { modelId } : {}),
      ...(workerModel !== undefined ? { workerModel } : {}),
      ...(loraWhitelist !== undefined ? { loraWhitelist } : {}),
    };
  }
  return { envClassId, models };
}

/** The registered spec the request's size, frames, steps, reference count and LoRA count match, if any. */
export function findImgvidSpec(reg: ImgvidRegistry, req: Pick<ImgvidRequest, 'model' | 'width' | 'height' | 'frames' | 'steps' | 'referenceImages' | 'loras'>): ImgvidSpec | undefined {
  const m = reg.models[req.model];
  if (m === undefined) return undefined;
  const refs = req.referenceImages?.length ?? 0;
  const loras = Array.isArray(req.loras) ? req.loras.length : 0;
  return m.specs.find((s) => s.width === req.width && s.height === req.height && s.frames === (req.frames ?? null) && s.steps === req.steps &&
    (s.references ?? 0) === refs && (s.loras ?? 0) === loras);
}

/** Whether a string is well-formed UTF-16 (no lone surrogate), so its UTF-8 bytes are defined. */
export function isWellFormedUtf16(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const d = i + 1 < s.length ? s.charCodeAt(i + 1) : 0;
      if (d < 0xdc00 || d > 0xdfff) return false;
      i++;
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      return false;
    }
  }
  return true;
}

const isInt = (x: unknown): x is number => typeof x === 'number' && Number.isSafeInteger(x);

/**
 * Reasons the request is outside the registration, in the reference's order and wording (an empty
 * list: registered). Width, height, steps and frames must be integers (booleans and fractions are
 * refused, as the reference refuses them). request_id length counts Unicode code points, as
 * Python's len() does; a request_id with a lone surrogate is refused as well, since its UTF-8 bytes
 * (which enter every leaf) are not defined (Python cannot encode it).
 */
export function checkImgvidRequest(reg: ImgvidRegistry, req: ImgvidRequest): string[] {
  if (reg.models[req.model] === undefined) return [`model ${req.model} not registered`];
  const errs: string[] = [];
  const dimsOk = isInt(req.width) && isInt(req.height) && isInt(req.steps) && (req.frames === null || req.frames === undefined || isInt(req.frames));
  const modelEntry = reg.models[req.model]!;
  const form = modelEntry.orderInput;
  if (!dimsOk || findImgvidSpec(reg, req) === undefined) {
    errs.push(form === undefined ? 'size/frames/steps not registered'
      : form.lora === undefined ? 'size/frames/steps/reference count not registered' : 'size/frames/steps/reference count/LoRA count not registered');
  }
  const g = req.guidance;
  if (form === undefined) {
    const bounds = imgvidModelGuidanceMilliBounds(modelEntry);
    if (bounds.custom) {
      if (typeof g !== 'number' || !Number.isFinite(g) || g < bounds.min / 1000 || g > bounds.max / 1000) {
        errs.push(`guidance must be in [${bounds.min / 1000}, ${bounds.max / 1000}]`);
      }
    } else if (typeof g !== 'number' || !Number.isFinite(g) || !(g > 1 && g <= 20)) {
      errs.push('guidance must be in (1, 20]: at <= 1 the pipeline drops CFG and the call layout changes');
    }
    if (req.referenceImages !== undefined && req.referenceImages.length > 0) errs.push('this model takes no reference images');
  } else {
    if (typeof g !== 'number' || !Number.isFinite(g) || g < form.guidanceMilliMin / 1000 || g > form.guidanceMilliMax / 1000) {
      errs.push(`guidance must be in [${form.guidanceMilliMin / 1000}, ${form.guidanceMilliMax / 1000}]`);
    }
    if (form.negativePrompt === 'empty' && req.negativePrompt) errs.push('negative_prompt must be empty: this model runs no negative branch');
    if (imgvidOrderInputIsP1(form) && (req.referenceImages?.length ?? 0) > 1) errs.push('mask_not_supported: this model takes at most one reference image and no mask');
    (req.referenceImages ?? []).forEach((s, i) => {
      const png = typeof s === 'string' ? imgvidBase64Decode(s) : undefined;
      const why = png === undefined ? 'reference_encoding' : checkImgvidReferencePng(png, form);
      if (why !== undefined) errs.push(`reference_images[${i}]: ${why}`);
    });
  }
  errs.push(...loraErrors(form, req.loras));
  errs.push(...whitelistErrors(modelEntry, req.model, form, req.loras));
  if (typeof req.seed !== 'bigint' || req.seed < 0n || req.seed >= SEED_LIMIT) errs.push('seed must be an integer in [0, 2^63)');
  if (typeof req.prompt !== 'string' || req.prompt === '') errs.push('prompt must be a non-empty string');
  if (req.negativePrompt !== null && typeof req.negativePrompt !== 'string') errs.push('negative_prompt must be a string or null');
  const ridLength = typeof req.requestId === 'string' ? [...req.requestId].length : 0;
  if (typeof req.requestId !== 'string' || ridLength < 1 || ridLength > 128) errs.push('request_id must be a string of 1..128 characters');
  else if (!isWellFormedUtf16(req.requestId)) errs.push('request_id must be well-formed Unicode (no lone surrogate)');
  return errs;
}

/** The request's `loras` against the entry's lora block, as the reference's `lora_errors` (empty: fine). */
function loraErrors(form: ImgvidOrderInputForm | undefined, loras: unknown): string[] {
  const lb = form?.lora;
  if (lb === undefined) return loras === undefined || (Array.isArray(loras) && loras.length === 0) ? [] : ['loras: this entry takes no LoRA'];
  if (loras === undefined) return [];
  if (!imgvidLorasWellTyped(loras)) return ['loras must be a list of {sha256, scale_milli}'];
  const errs: string[] = [];
  // every rule over the whole list, as the reference reports them
  const checks: [boolean, string][] = [
    [!loras.every((x) => /^[0-9a-f]{64}$/.test(x.sha256)), 'loras: sha256 must be 64 lowercase hex'],
    [!loras.every((x) => x.scaleMilli >= lb.scaleMilliMin && x.scaleMilli <= lb.scaleMilliMax), `loras: scale_milli must be in [${lb.scaleMilliMin}, ${lb.scaleMilliMax}]`],
    [new Set(loras.map((x) => x.sha256)).size !== loras.length, 'loras: the same file twice'],
    [loras.length > lb.maxLoras, `loras: at most ${lb.maxLoras}`],
  ];
  for (const [broken, why] of checks) if (broken) errs.push(why);
  return errs;
}

/**
 * The request's LoRAs against the entry's registered whitelist (cortex AssembleRefRequest calls
 * ResolveAndValidateOrderLora for each): an entry with a whitelist takes only its items, at most
 * their max strength. The request carries each strength explicitly (the SDK resolves a left-out one
 * before writing the input).
 */
function whitelistErrors(model: ImgvidModel, name: string, form: ImgvidOrderInputForm | undefined, loras: unknown): string[] {
  if (form?.lora === undefined || model.loraWhitelist === undefined || !imgvidLorasWellTyped(loras)) return [];
  const errs: string[] = [];
  loras.forEach((l, i) => {
    const r = imgvidResolveWhitelistLora({ whitelist: model.loraWhitelist, lora: form.lora, modelNames: [name, ...(model.workerModel ? [model.workerModel] : [])] }, l.sha256, l.scaleMilli);
    if ('reason' in r) errs.push(`loras[${i}]: ${r.reason}`);
  });
  return errs;
}

/** checkImgvidRequest, throwing SDK_LOCAL_IMGVID_REQUEST_INVALID (`details.errors`) when it finds anything. */
export function assertImgvidRequest(reg: ImgvidRegistry, req: ImgvidRequest): void {
  const errors = checkImgvidRequest(reg, req);
  if (errors.length > 0) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_IMGVID_REQUEST_INVALID', `image/video request ${JSON.stringify(req.requestId)}: ${errors.join('; ')}`, {
      details: { errors },
    });
  }
}

/**
 * The work units W of the request's spec (ADR-0046: what the order's max_output_tokens must be).
 * Throws SDK_LOCAL_IMGVID_REQUEST_INVALID when the request is outside the registration, and
 * SDK_LOCAL_IMGVID_SPEC_NOT_OPEN when its spec has no W (registered but not open).
 */
export function imgvidWorkUnits(reg: ImgvidRegistry, req: ImgvidRequest): number {
  assertImgvidRequest(reg, req);
  const spec = findImgvidSpec(reg, req)!;
  if (spec.workUnits === undefined) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_IMGVID_SPEC_NOT_OPEN',
      `image/video spec ${req.model} ${req.width}x${req.height}${req.frames === null ? '' : `x${req.frames}`} ${req.steps} steps has no work units: it is not open`);
  }
  return spec.workUnits;
}
