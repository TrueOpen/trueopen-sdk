import { TrueOpenError } from '../errors/errors';
import { diffusionGenerationParams } from '../order/task-order-input';
import type { GenerationParamsV1 } from '../order/task-order';
import { IMGVID_TASK_TYPE, imgvidSpecForWorkUnits } from './assemble';
import type { ImgvidRegisteredModel, ImgvidTaskType } from './assemble';
import { imgvidOrderInputJson } from './order-input';
import { imgvidBase64 } from './reference';
import type { ImgvidOrderInput } from './order-input';
import { checkImgvidRequest } from './request';
import type { ImgvidSpec } from './request';
import type { DiffusionModelManifestV1 } from '../manifest/model-manifest';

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
 * The price of an image/video order at a price_bid (per million work units): what the user signs
 * for, shown in work units, never tokens.
 */
export interface ImgvidQuote {
  /** W, the order's max_output_tokens. */
  readonly workUnits: bigint;
  readonly priceBid: bigint;
  /** floor(W x price_bid / 1e6), the Worker's maximum. */
  readonly inferenceFee: bigint;
  /** floor(inferenceFee x verify_ratio_bps / 1e4). */
  readonly verifyFee: bigint;
  /** inferenceFee + verifyFee; must be at least minOrderValue. */
  readonly orderValue: bigint;
  /** The profile's min_order_value. */
  readonly minOrderValue: bigint;
}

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
  const json = imgvidOrderInputJson(p.input, form);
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

/** The task type an image/video spec is ordered with: IMAGE_GENERATION without frames, VIDEO_GENERATION with. */
export function imgvidTaskTypeOf(spec: ImgvidSpec): ImgvidTaskType {
  return spec.frames === null ? IMGVID_TASK_TYPE.IMAGE_GENERATION : IMGVID_TASK_TYPE.VIDEO_GENERATION;
}
