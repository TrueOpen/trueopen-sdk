import { randomBytes } from '@noble/hashes/utils';
import { sha256 } from '../codec/hash';
import { TrueOpenError } from '../errors/errors';
import { toHex } from '../util/bytes';
import { checkImgvidRequest, imgvidRegistryFromJson } from './request';
import type { ImgvidModel, ImgvidRegistry, ImgvidRequest, ImgvidSpec } from './request';

/**
 * Assembling the full image/video request from the order and chain facts (ADR-0046 decision 4,
 * imgvid-check delivery doc §2.2 as of 561e903). The order's input carries only prompt,
 * negative_prompt, seed and guidance; the rest follows from the chain:
 *
 * - model: the registry entry whose model id equals the profile's `registration_hash`, where
 *   model id = SHA256(canon([env_class_id, entry])) and canon is the reference's
 *   `json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=False)`;
 * - width, height, frames, steps: the spec of that entry whose `work_units` equals the order's W
 *   (its max_output_tokens); W is unique within an entry;
 * - request_id: the task id as 64 lowercase hex characters, without 0x.
 */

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
  return { registry, name, model: registry.models[name]!, modelId: want };
}

/** The spec of a model whose work units equal the order's W. */
export function imgvidSpecForWorkUnits(model: ImgvidModel, workUnits: number | bigint): ImgvidSpec {
  const w = typeof workUnits === 'bigint' ? workUnits : BigInt(workUnits);
  const hits = model.specs.filter((s) => s.workUnits !== undefined && BigInt(s.workUnits) === w);
  if (hits.length !== 1) {
    throw invalid('SDK_LOCAL_IMGVID_SPEC_NOT_OPEN',
      hits.length === 0 ? `no open spec has work units ${w}` : `several specs have work units ${w}: W must be unique within a model`);
  }
  return hits[0]!;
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

/** What the order's input carries (ADR-0046 decision 4); the rest of the request follows from the chain. */
export interface ImgvidOrderInput {
  readonly prompt: string;
  /** Absent or null: an empty string, which the reference treats the same. */
  readonly negativePrompt?: string | null;
  /** In [0, 2^63). Absent: drawn at random (randomImgvidSeed) before signing. */
  readonly seed?: bigint;
  readonly guidance: number;
}

/**
 * The full request handed to the Worker and the verifiers: the order input completed from the
 * profile's registration (the entry whose model id is `registrationHash`), the spec whose W is the
 * order's max_output_tokens, and the task id. Refused when the result is outside the registration
 * (SDK_LOCAL_IMGVID_REQUEST_INVALID, `details.errors`). Pass the same seed when re-signing the same
 * order: a request assembled without one draws a new seed.
 */
export function assembleImgvidRequest(p: {
  readonly registryJson: unknown;
  readonly registrationHash: string;
  readonly workUnits: number | bigint;
  readonly taskId: string;
  readonly input: ImgvidOrderInput;
}): { readonly request: ImgvidRequest; readonly model: ImgvidRegisteredModel } {
  const model = imgvidModelForRegistration(p.registryJson, p.registrationHash);
  const spec = imgvidSpecForWorkUnits(model.model, p.workUnits);
  const request: ImgvidRequest = {
    requestId: imgvidRequestId(p.taskId),
    model: model.name,
    prompt: p.input.prompt,
    negativePrompt: p.input.negativePrompt ?? '',
    seed: p.input.seed ?? randomImgvidSeed(),
    steps: spec.steps,
    width: spec.width,
    height: spec.height,
    frames: spec.frames,
    guidance: p.input.guidance,
  };
  const errors = checkImgvidRequest(model.registry, request);
  if (errors.length > 0) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_IMGVID_REQUEST_INVALID', `image/video request: ${errors.join('; ')}`, { details: { errors } });
  }
  return { request, model };
}

/**
 * The full request as the reference's JSON (what a Worker or verifier hands to `ivc`): snake_case
 * keys, seed as a JSON integer written exactly (`check_request` refuses a string) and guidance as a
 * float, byte for byte what the reference's `json.dumps(separators=(",", ":"))` writes. The
 * order's own input encoding (seed as a decimal string) is wire's, not this.
 */
export function imgvidRequestJson(req: ImgvidRequest): string {
  const fields: [string, string][] = [
    ['request_id', JSON.stringify(req.requestId)],
    ['model', JSON.stringify(req.model)],
    ['prompt', JSON.stringify(req.prompt)],
    ['negative_prompt', JSON.stringify(req.negativePrompt)],
    ['seed', req.seed.toString()],
    ['steps', String(req.steps)],
    ['width', String(req.width)],
    ['height', String(req.height)],
    ['frames', JSON.stringify(req.frames)],
    // A float, as the reference writes it: 5 as 5.0 (shortest round-trip otherwise, as in Python).
    ['guidance', Number.isInteger(req.guidance) ? `${req.guidance}.0` : JSON.stringify(req.guidance)],
  ];
  return `{${fields.map(([k, v]) => `${JSON.stringify(k)}:${v}`).join(',')}}`;
}
