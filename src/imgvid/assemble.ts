import { randomBytes } from '@noble/hashes/utils';
import { sha256 } from '../codec/hash';
import { TrueOpenError } from '../errors/errors';
import { TASK_TYPE } from '../order/task-order';
import { toHex } from '../util/bytes';
import { imgvidOrderInputJson } from './order-input';
import type { ImgvidOrderInput } from './order-input';
import { checkImgvidRequest, imgvidRegistryFromJson } from './request';
import { imgvidBase64 } from './reference';
import type { ImgvidModel, ImgvidRegistry, ImgvidRequest, ImgvidSpec } from './request';

/**
 * Assembling the full image/video request from the order and chain facts (ADR-0046 decision 4;
 * TrueOpen/wire#69 docs/ANCHOR_DIFFUSION_STEP_SAMPLING_V1.md §3, §4.3; imgvid-check delivery doc
 * §2.2 as of bdba836). The order's input carries only prompt, negative_prompt, seed and
 * guidance_milli; the rest follows from the chain:
 *
 * - model: the registry entry whose model id equals the profile's `registration_hash`, where
 *   model id = SHA256(canon([env_class_id, entry])) and canon is the reference's
 *   `json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=False)`;
 * - width, height, frames, steps: the spec of that entry whose `work_units` equals the order's W
 *   (its max_output_tokens), W being unique within an entry; the spec must match the task type
 *   (frames null for IMAGE_GENERATION, not null for VIDEO_GENERATION);
 * - request_id: the task id as 64 lowercase hex characters, without 0x;
 * - guidance: guidance_milli / 1000.
 */

/** The task types of image and video generation: TASK_TYPE.IMAGE_GENERATION (5) and VIDEO_GENERATION (7). */
export type ImgvidTaskType = typeof TASK_TYPE.IMAGE_GENERATION | typeof TASK_TYPE.VIDEO_GENERATION;

function invalid(code: string, message: string): TrueOpenError {
  return new TrueOpenError('SDK_LOCAL', code, message);
}

const registryInvalid = (why: string): TrueOpenError => invalid('SDK_LOCAL_IMGVID_REGISTRY_INVALID', `image/video registry: ${why}`);

/**
 * The reference's canonical JSON, for the values a registry entry holds. Refused where JavaScript
 * and Python would write different bytes: a non-integer number (float formatting differs), an
 * integer beyond 2^53 (JSON.parse already lost it), a key outside the Basic Multilingual Plane
 * (Python sorts keys by code point, JavaScript by UTF-16 unit) or a lone surrogate.
 */
function canon(x: unknown, where: string): string {
  if (x === null || typeof x === 'boolean') return JSON.stringify(x);
  if (typeof x === 'number') {
    if (!Number.isSafeInteger(x)) throw registryInvalid(`${where} is ${x}: only integers up to 2^53 hash the same in JavaScript and Python`);
    return String(x);
  }
  if (typeof x === 'string') {
    if (!/^(?:[^\ud800-\udfff]|[\ud800-\udbff][\udc00-\udfff])*$/.test(x)) throw registryInvalid(`${where} is not well-formed Unicode`);
    return JSON.stringify(x);
  }
  if (Array.isArray(x)) return `[${x.map((v, i) => canon(v, `${where}[${i}]`)).join(',')}]`;
  if (typeof x === 'object') {
    const o = x as Record<string, unknown>;
    const keys = Object.keys(o);
    for (const k of keys) if (/[\ud800-\udfff]/.test(k)) throw registryInvalid(`${where} has a key outside the Basic Multilingual Plane`);
    keys.sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canon(o[k], `${where}.${k}`)}`).join(',')}}`;
  }
  throw registryInvalid(`${where} is not a JSON value`);
}

/** The reference's model id of a registry entry: SHA256(canon([env_class_id, entry])), 64 lowercase hex. */
export function imgvidModelId(envClassId: string, entry: unknown): string {
  return toHex(sha256(new TextEncoder().encode(canon([envClassId, entry], 'entry'))));
}

/** The registry entry a profile's registration_hash pins, with its model id recomputed. */
export interface ImgvidRegisteredModel {
  readonly registry: ImgvidRegistry;
  readonly name: string;
  readonly model: ImgvidModel;
  /** 64 lowercase hex: equals the registration_hash. */
  readonly modelId: string;
}

function hex64(field: string, v: string): string {
  const h = (v.startsWith('0x') ? v.slice(2) : v).toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(h)) throw invalid('SDK_LOCAL_IMGVID_REQUEST_INVALID', `${field} is not 32 bytes of hex: ${JSON.stringify(v)}`);
  return h;
}

/**
 * The entry of the registry (registry.json, already checked against the manifest's SHA-256) whose
 * model id equals `registrationHash`. The model id is recomputed from the entry, not read from
 * `model_ids`: an entry that does not hash to the registration is not used.
 */
export function imgvidModelForRegistration(registryJson: unknown, registrationHash: string): ImgvidRegisteredModel {
  const registry = imgvidRegistryFromJson(registryJson);
  const want = hex64('registration_hash', registrationHash);
  const entries = (registryJson as { models: Record<string, unknown> }).models;
  const hits = Object.keys(entries).filter((name) => imgvidModelId(registry.envClassId, entries[name]) === want);
  if (hits.length !== 1) {
    throw invalid('SDK_LOCAL_IMGVID_MODEL_NOT_REGISTERED',
      hits.length === 0 ? `no entry of the registry hashes to registration_hash ${want}` : `several entries hash to registration_hash ${want}`);
  }
  const name = hits[0]!;
  const model = registry.models[name];
  if (model === undefined) {
    throw invalid('SDK_LOCAL_IMGVID_MODEL_NOT_REGISTERED', `registry entry ${name} of registration_hash ${want} is a speech entry, not an image/video one`);
  }
  return { registry, name, model, modelId: want };
}

/**
 * The spec of a model whose work units equal the order's W and which matches the task type (frames
 * null for an image, not null for a video). None: SDK_LOCAL_IMGVID_SPEC_NOT_OPEN, the task has no
 * request.
 */
export function imgvidSpecForWorkUnits(model: ImgvidModel, workUnits: number | bigint, taskType: ImgvidTaskType): ImgvidSpec {
  const w = typeof workUnits === 'bigint' ? workUnits : BigInt(workUnits);
  const hits = model.specs.filter((s) => s.workUnits !== undefined && BigInt(s.workUnits) === w);
  if (hits.length !== 1) {
    throw invalid('SDK_LOCAL_IMGVID_SPEC_NOT_OPEN',
      hits.length === 0 ? `no open spec has work units ${w}` : `several specs have work units ${w}: W must be unique within a model`);
  }
  const spec = hits[0]!;
  const video = taskType === TASK_TYPE.VIDEO_GENERATION;
  if (taskType !== TASK_TYPE.IMAGE_GENERATION && !video) throw invalid('SDK_LOCAL_IMGVID_SPEC_NOT_OPEN', `task type ${taskType} is not image or video generation`);
  if ((spec.frames !== null) !== video) {
    throw invalid('SDK_LOCAL_IMGVID_SPEC_NOT_OPEN', `the spec with work units ${w} is ${spec.frames === null ? 'an image' : 'a video'} spec, not for task type ${taskType}`);
  }
  return spec;
}

/** request_id from a task id: its 64 lowercase hex characters, without 0x. */
export function imgvidRequestId(taskId: string): string {
  return hex64('task_id', taskId);
}

const SEED_BITS = 63n;

/** A seed drawn uniformly from [0, 2^63) with the platform's cryptographic random source. */
export function randomImgvidSeed(): bigint {
  const b = randomBytes(8);
  let v = 0n;
  for (const x of b) v = (v << 8n) | BigInt(x);
  return v & ((1n << SEED_BITS) - 1n);
}

/**
 * The full request handed to the step checker by the SDK, the Builders, the Worker and every panel
 * member: the order's input (as parseImgvidOrderInput reads it) completed from the profile's
 * registration (the entry whose model id is `registrationHash`), the spec whose W is the order's
 * max_output_tokens and which matches its task type, and the task id. An input a reader would
 * refuse is SDK_LOCAL_IMGVID_INPUT_INVALID; a result outside the registration is
 * SDK_LOCAL_IMGVID_REQUEST_INVALID (`details.errors`).
 */
export function assembleImgvidRequest(p: {
  readonly registryJson: unknown;
  readonly registrationHash: string;
  readonly taskType: ImgvidTaskType;
  readonly workUnits: number | bigint;
  readonly taskId: string;
  readonly input: ImgvidOrderInput;
}): { readonly request: ImgvidRequest; readonly model: ImgvidRegisteredModel } {
  const model = imgvidModelForRegistration(p.registryJson, p.registrationHash);
  const form = model.model.orderInput;
  imgvidOrderInputJson(p.input, model.model); // the input rules
  const spec = imgvidSpecForWorkUnits(model.model, p.workUnits, p.taskType);
  const request: ImgvidRequest = {
    requestId: imgvidRequestId(p.taskId),
    model: model.name,
    prompt: p.input.prompt,
    negativePrompt: p.input.negativePrompt,
    seed: p.input.seed,
    steps: spec.steps,
    width: spec.width,
    height: spec.height,
    frames: spec.frames,
    guidance: p.input.guidanceMilli / 1000,
    ...(form !== undefined ? { referenceImages: (p.input.referenceImages ?? []).map(imgvidBase64) } : {}),
    ...(form?.lora !== undefined ? { loras: (p.input.loras ?? []).map((x) => ({ sha256: x.sha256, scaleMilli: x.scaleMilli })) } : {}),
    ...(spec.n !== undefined && spec.n > 1 ? { n: spec.n } : {}),
  };
  if (form !== undefined && (spec.references ?? 0) !== request.referenceImages!.length) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_IMGVID_REQUEST_INVALID',
      `image/video request: reference_count: the spec with work units ${p.workUnits} takes ${spec.references ?? 0} reference images`,
      { details: { errors: ['reference_count'] } });
  }
  // wire ANCHOR_DIFFUSION_LORA_V1 section 4: after the reference count, the LoRA count must be the spec's
  if (form?.lora !== undefined && (spec.loras ?? 0) !== request.loras!.length) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_IMGVID_REQUEST_INVALID',
      `image/video request: lora_count: the spec with work units ${p.workUnits} takes ${spec.loras ?? 0} LoRAs`,
      { details: { errors: ['lora_count'] } });
  }
  const errors = checkImgvidRequest(model.registry, request);
  if (errors.length > 0) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_IMGVID_REQUEST_INVALID', `image/video request: ${errors.join('; ')}`, { details: { errors } });
  }
  return { request, model };
}

/**
 * The full request as JSON for `ivc`: snake_case keys, seed as a JSON integer written exactly
 * (`check_request` refuses a string). The request is never hashed, so its form is free; this writes
 * checker canonical JSON (sorted keys, guidance as a float: 5 as 5.0), as the wire#69 vectors do.
 * The order's own input (seed as a decimal string) is imgvidOrderInputJson.
 */
export function imgvidRequestJson(req: ImgvidRequest): string {
  const g = req.guidance;
  const fields: [string, string][] = [
    ['frames', JSON.stringify(req.frames)],
    // Shortest round trip, as in Python; no exponent form for guidance in (1, 20].
    ['guidance', Number.isInteger(g) ? `${g}.0` : JSON.stringify(g)],
    ['height', String(req.height)],
    ...(req.loras !== undefined
      ? [['loras', `[${req.loras.map((x) => `{"scale_milli":${x.scaleMilli},"sha256":${JSON.stringify(x.sha256)}}`).join(',')}]`] as [string, string]]
      : []),
    ['model', JSON.stringify(req.model)],
    // cortex writes n only above 1 (n=1 and n=0 both leave it out)
    ...(req.n !== undefined && req.n > 1 ? [['n', String(req.n)] as [string, string]] : []),
    ['negative_prompt', JSON.stringify(req.negativePrompt)],
    ['prompt', JSON.stringify(req.prompt)],
    ['request_id', JSON.stringify(req.requestId)],
    ['seed', req.seed.toString()],
    ['steps', String(req.steps)],
    ['width', String(req.width)],
  ];
  if (req.referenceImages !== undefined) {
    fields.splice(fields.findIndex(([k]) => k === 'request_id'), 0, ['reference_images', `[${req.referenceImages.map((r) => JSON.stringify(r)).join(',')}]`]);
  }
  return `{${fields.map(([k, v]) => `${JSON.stringify(k)}:${v}`).join(',')}}`;
}
