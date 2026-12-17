import { TrueOpenError } from '../errors/errors';
import { diffusionGenerationParams } from '../order/task-order-input';
import type { GenerationParamsV1 } from '../order/task-order';
import { imgvidSpecForWorkUnits } from './assemble';
import { TASK_TYPE } from '../order/task-order';
import type { ImgvidRegisteredModel, ImgvidTaskType } from './assemble';
import { imgvidOrderInputJson } from './order-input';
import { imgvidBase64 } from './reference';
import { imgvidResolveWhitelistLora } from './lora';
import type { ImgvidLora, ImgvidLoraChoice } from './lora';
import type { ImgvidOrderInput } from './order-input';
import { checkImgvidRequest } from './request';
import type { ImgvidSpec } from './request';
import type { DiffusionModelManifestV1 } from '../manifest/model-manifest';
import type { OrderQuote } from '../order/order-quote';

/** An image/video profile's step checker registration, as TrueOpenClient.imgvidRegistration reads it. */
export interface ImgvidRegistration {
  /** The verified DiffusionModelProfileManifestV1. */
  readonly manifest: DiffusionModelManifestV1;
  /** The profile's task types on chain, without prefix (IMAGE_GENERATION, VIDEO_GENERATION). */
  readonly taskTypes: readonly string[];
  /** The registry entry the profile pins (its model id is the registration_hash). */
  readonly registered: ImgvidRegisteredModel;
  /** The parsed registry, for assembleImgvidRequest. */
  readonly registryJson: unknown;
  /** The entry's specs that have work units W, in registry order. */
  readonly openSpecs: readonly ImgvidSpec[];
}

/**
 * The quote of an image/video order (OrderQuote, prices per million work units): what the user
 * signs for, shown in work units, never tokens. `workUnits` is `maxOutputTokens`.
 */
export type ImgvidQuote = OrderQuote & { readonly workUnits: bigint };

/**
 * The image/video fields of an order (wire#69 ANCHOR_DIFFUSION_STEP_SAMPLING_V1 §4.1–4.3), to be
 * spread into `TaskOrderIntent` and `OpenTaskParams` next to the caller's own amounts, buckets and
 * order window.
 */
export interface ImgvidOrderParts {
  readonly taskType: ImgvidTaskType;
  /** The order input's exact bytes; input_hash is their SHA-256. */
  readonly payload: Uint8Array;
  /** max_output_tokens = W, max_output_duration = W x 10 ms, the fixed decoding params. */
  readonly generationParams: GenerationParamsV1;
  /** For OpenTaskParams.inputMediaType. */
  readonly inputMediaType: 'application/json';
  /** The spec W selects. */
  readonly spec: ImgvidSpec;
  /** The input as written, its seed included: keep it to re-sign the same order. */
  readonly input: ImgvidOrderInput;
}

/** A request_id of the right form, for checking a request before the task id is known. */
const PLACEHOLDER_REQUEST_ID = '0'.repeat(64);

/**
 * The image/video fields of an order for the registry entry a profile pins (`registered`, as
 * ManifestSource.fetchIvcRegistry returns it): the spec whose work units are `workUnits` and which
 * matches `taskType` (SDK_LOCAL_IMGVID_SPEC_NOT_OPEN otherwise), the input bytes
 * (SDK_LOCAL_IMGVID_INPUT_INVALID for an input a reader would refuse) and the generation params.
 * The full request that follows from them must pass the request check
 * (SDK_LOCAL_IMGVID_REQUEST_INVALID), as the dispatch Builder requires before it dispatches.
 */
export function imgvidOrderParts(p: {
  readonly registered: ImgvidRegisteredModel;
  readonly taskType: ImgvidTaskType;
  readonly workUnits: number | bigint;
  readonly input: ImgvidOrderInput;
}): ImgvidOrderParts {
  const spec = imgvidSpecForWorkUnits(p.registered.model, p.workUnits, p.taskType);
  const form = p.registered.model.orderInput;
  // W picks the spec, and the spec fixes how many reference images the order carries. The request
  // check looks a spec up by size and steps (and the counts), so it would find a sibling spec with
  // another W and pass: check the count against the spec W picked (the dispatch Builder and the
  // checker refuse a mismatch).
  const refs = p.input.referenceImages?.length ?? 0;
  if (refs !== (spec.references ?? 0)) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_IMGVID_REQUEST_INVALID',
      `the spec with work units ${p.workUnits} takes ${spec.references ?? 0} reference images, got ${refs}`, { details: { errors: ['reference_count'] } });
  }
  const loras = p.input.loras?.length ?? 0;
  if (loras !== (spec.loras ?? 0)) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_IMGVID_REQUEST_INVALID',
      `the spec with work units ${p.workUnits} takes ${spec.loras ?? 0} LoRAs, got ${loras}`, { details: { errors: ['lora_count'] } });
  }
  const json = imgvidOrderInputJson(p.input, p.registered.model);
  const errors = checkImgvidRequest(p.registered.registry, {
    requestId: PLACEHOLDER_REQUEST_ID,
    model: p.registered.name,
    prompt: p.input.prompt,
    negativePrompt: p.input.negativePrompt,
    seed: p.input.seed,
    steps: spec.steps,
    width: spec.width,
    height: spec.height,
    frames: spec.frames,
    guidance: p.input.guidanceMilli / 1000,
    ...(form !== undefined ? { referenceImages: (p.input.referenceImages ?? []).map(imgvidBase64) } : {}),
    ...(form?.lora !== undefined ? { loras: p.input.loras ?? [] } : {}),
  });
  if (errors.length > 0) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_IMGVID_REQUEST_INVALID', `image/video request: ${errors.join('; ')}`, { details: { errors } });
  }
  return {
    taskType: p.taskType,
    payload: new TextEncoder().encode(json),
    generationParams: diffusionGenerationParams(BigInt(spec.workUnits!)),
    inputMediaType: 'application/json',
    spec,
    input: p.input,
  };
}

/**
 * The LoRAs of an order, resolved against the entry the profile pins: each choice names a whitelist
 * item by `loraId` or by `sha256` (P1: the registered LoRAs the Worker and the panel hold), and a
 * left-out `scaleMilli` is the item's default_scale_milli. The result carries every strength
 * explicitly, in the caller's order, so the input bytes say exactly which strengths apply.
 * Refusals follow cortex `Entry.ResolveAndValidateOrderLora` (SDK_LOCAL_IMGVID_REQUEST_INVALID,
 * `details.errors`: lora_not_whitelisted, lora_model_incompatible, lora_default_scale_missing,
 * lora_weight_exceeds_max, lora_scale_range, lora_hash_format). An entry without a lora block takes
 * no LoRA (SDK_LOCAL_IMGVID_INPUT_INVALID unknown_key); without a whitelist each choice must give
 * `sha256` and `scaleMilli` (an uploaded file in the Builders' store).
 */
export function imgvidResolveLoraChoices(registered: ImgvidRegisteredModel, choices: readonly ImgvidLoraChoice[]): ImgvidLora[] {
  const model = registered.model;
  const lb = model.orderInput?.lora;
  if (choices.length === 0) return [];
  if (lb === undefined) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_IMGVID_INPUT_INVALID', `image/video order input: model ${registered.name} takes no LoRA`, { details: { reason: 'unknown_key' } });
  }
  const refuse = (i: number, reason: string, why: string): never => {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_IMGVID_REQUEST_INVALID', `image/video request: loras[${i}]: ${reason}${why ? `: ${why}` : ''}`,
      { details: { errors: [reason], index: i } });
  };
  const names = [registered.name, ...(model.workerModel !== undefined ? [model.workerModel] : [])];
  return choices.map((c, i): ImgvidLora => {
    let sha = typeof c.sha256 === 'string' ? c.sha256.trim().toLowerCase() : undefined;
    if (c.loraId !== undefined) {
      const item = model.loraWhitelist?.find((x) => x.loraId === c.loraId);
      if (item === undefined) return refuse(i, 'lora_not_whitelisted', `no registered LoRA named ${JSON.stringify(c.loraId)}`);
      if (sha !== undefined && sha !== item.sha256) return refuse(i, 'lora_not_whitelisted', `${JSON.stringify(c.loraId)} is not ${sha}`);
      sha = item.sha256;
    }
    if (sha === undefined) return refuse(i, 'lora_hash_format', 'give sha256 or loraId');
    // A given strength is written as given: the input rules (range) and then the request's whitelist
    // check refuse it in the reader's order, as the Builders and the Worker would.
    if (c.scaleMilli !== undefined) return { sha256: sha, scaleMilli: c.scaleMilli };
    const r = imgvidResolveWhitelistLora({ whitelist: model.loraWhitelist, lora: lb, modelNames: names }, sha, undefined);
    if ('reason' in r) return refuse(i, r.reason, '');
    return { sha256: sha, scaleMilli: r.scaleMilli };
  });
}

/** The task type an image/video spec is ordered with: IMAGE_GENERATION without frames, VIDEO_GENERATION with. */
export function imgvidTaskTypeOf(spec: ImgvidSpec): ImgvidTaskType {
  return spec.frames === null ? TASK_TYPE.IMAGE_GENERATION : TASK_TYPE.VIDEO_GENERATION;
}
