import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { diffusionGenerationParams } from '../../src/order/task-order-input';
import { imgvidOrderParts, imgvidTaskTypeOf } from '../../src/imgvid/order';
import { imgvidModelForRegistration } from '../../src/imgvid/assemble';
import { TASK_TYPE } from '../../src/order/task-order';
import { parseImgvidOrderInput } from '../../src/imgvid/order-input';
import { ManifestSource } from '../../src/manifest/manifest-source';
import type { ProfileManifestState } from '../../src/manifest/model-manifest';
import { TrueOpenClient } from '../../src/client';

/**
 * Anchors: wire testdata/v1/task/anchor_diffusion_v1.json (generation params of an image and a
 * video order, the registry) and testdata/v1/hub/model_profile_diffusion_v1.json (the profile).
 */
const A = JSON.parse(readFileSync('third_party/wire/testdata/v1/task/anchor_diffusion_v1.json', 'utf8'));
const P = JSON.parse(readFileSync('third_party/wire/testdata/v1/hub/model_profile_diffusion_v1.json', 'utf8'));
const REGISTRY = JSON.parse(A.registry_file_utf8);
const IMAGE_A = P.manifest.ivc_registry.model_id as string;

describe('diffusion generation params (wire#69 §4.1)', () => {
  it('match the image and video vectors field by field', () => {
    for (const name of ['generation_params_image', 'generation_params_video']) {
      const want = JSON.parse(A.vectors.find((v: { name: string }) => v.name === name).payload_utf8);
      const g = diffusionGenerationParams(BigInt(want.max_output_tokens));
      const d = g.decodingParams;
      expect({
        generation_params_schema_version: g.generationParamsSchemaVersion,
        max_output_tokens: Number(g.maxOutputTokens),
        max_output_duration: Number(g.maxOutputDuration),
        decoding_params: {
          frequency_penalty_milli: d.frequencyPenaltyMilli, presence_penalty_milli: d.presencePenaltyMilli,
          repetition_penalty_ppm: d.repetitionPenaltyPpm, sampling_enabled: d.samplingEnabled, seed: Number(d.seed),
          stop_sequences: d.stopSequences, stop_token_ids: d.stopTokenIds, temperature_milli: d.temperatureMilli,
          top_k: d.topK, top_p_ppm: d.topPPpm,
        },
      }, name).toEqual({
        generation_params_schema_version: want.generation_params_schema_version,
        max_output_tokens: want.max_output_tokens,
        max_output_duration: want.max_output_duration,
        decoding_params: want.decoding_params,
      });
    }
  });
});

describe('imgvidOrderParts', () => {
  const registered = imgvidModelForRegistration(REGISTRY, IMAGE_A);
  const input = { prompt: 'a red bicycle', negativePrompt: '', seed: 42n, guidanceMilli: 7500 };

  it('builds the input bytes, the generation params and the spec for W', () => {
    const spec = registered.model.specs.find((s) => s.workUnits !== undefined)!;
    const parts = imgvidOrderParts({ registered, taskType: imgvidTaskTypeOf(spec), workUnits: spec.workUnits!, input });
    expect(parts.taskType).toBe(TASK_TYPE.IMAGE_GENERATION);
    expect(new TextDecoder().decode(parts.payload)).toBe('{"guidance_milli":7500,"negative_prompt":"","prompt":"a red bicycle","seed":"42"}');
    expect(parseImgvidOrderInput(parts.payload)).toEqual({ ok: true, input });
    expect(parts.generationParams).toEqual(diffusionGenerationParams(BigInt(spec.workUnits!)));
    expect(parts.inputMediaType).toBe('application/json');
    expect(parts.spec).toEqual(spec);
  });

  it('refuses the other task type, a W no spec has and a bad input', () => {
    const w = registered.model.specs.find((s) => s.workUnits !== undefined)!.workUnits!;
    const code = (k: string) => expect.objectContaining({ code: k });
    expect(() => imgvidOrderParts({ registered, taskType: 7, workUnits: w, input })).toThrow(code('SDK_LOCAL_IMGVID_SPEC_NOT_OPEN'));
    expect(() => imgvidOrderParts({ registered, taskType: 5, workUnits: 1, input })).toThrow(code('SDK_LOCAL_IMGVID_SPEC_NOT_OPEN'));
    expect(() => imgvidOrderParts({ registered, taskType: 5, workUnits: w, input: { ...input, prompt: '' } })).toThrow(code('SDK_LOCAL_IMGVID_INPUT_INVALID'));
  });
});

describe('TrueOpenClient.prepareImgvidOrder', () => {
  const PROJ = P.projection;
  const state: ProfileManifestState = {
    modelId: PROJ.model_id, profileVersion: 1n, manifestHash: PROJ.manifest_hash, manifestUri: PROJ.manifest_uri,
    previousProfileVersion: 0n, tokenizerHash: PROJ.tokenizer_hash, schemaHash: PROJ.schema_hash, runtimeClass: PROJ.runtime_class,
    requiredTopK: 0n, taskTypes: PROJ.task_types, generationType: PROJ.generation_type, resourceTier: BigInt(PROJ.resource_tier),
    minStake: BigInt(PROJ.min_stake.amount), challengeOpenWindowBlocks: BigInt(PROJ.challenge_open_window_blocks),
    pricing: { initialOutputPrice: 2000n, minOrderValue: 100000n, verifyRatioBps: 1000n },
    registrationDigest: '', proposerAddress: P.proposer_address, registrationHash: IMAGE_A,
  };
  const manifestBytes = new TextEncoder().encode(P.vectors.find((v: { name: string }) => v.name === 'diffusion_model_manifest_v1').payload_utf8);
  const bodies: Record<string, Uint8Array> = {
    [PROJ.manifest_uri]: manifestBytes,
    [P.manifest.ivc_registry.registry_uri]: new TextEncoder().encode(A.registry_file_utf8),
  };
  const manifestSource = new ManifestSource({
    reader: { getProfileManifestState: async () => state },
    fetcher: async (url) => { const b = bodies[url]; if (b === undefined) throw new Error(url); return b; },
  });
  const client = new TrueOpenClient({
    chainId: 'trueopen-localnet-1', userAddress: 'trueopen1jah6xx0ve056wgl3cxlxhe393ywwwyuamfl037',
    wallet: { signTypedData: async () => new Uint8Array(65) }, chain: {} as never, ingressTransport: {} as never, manifestSource,
  });

  it('lists the open specs and prepares an image order, drawing the seed', async () => {
    const reg = await client.imgvidRegistration(PROJ.model_id, 1n);
    expect(reg.registered.name).toBe('image-a');
    expect(reg.openSpecs.length).toBeGreaterThan(0);
    const w = reg.openSpecs[0]!.workUnits!;
    const parts = await client.prepareImgvidOrder({ modelId: PROJ.model_id, profileVersion: 1n, workUnits: w, prompt: 'a red bicycle', guidanceMilli: 7500 });
    expect(parts.taskType).toBe(5);
    expect(parts.generationParams.maxOutputTokens).toBe(BigInt(w));
    expect(parts.input.seed >= 0n && parts.input.seed < 1n << 63n).toBe(true);
    expect(parseImgvidOrderInput(parts.payload)).toEqual({ ok: true, input: parts.input });
    // Quoted at the profile's reference price (2000 per million work units, verify 10%).
    const fee = (BigInt(w) * 2000n) / 1_000_000n;
    expect(parts.quote).toEqual({
      workUnits: BigInt(w), maxOutputTokens: BigInt(w), priceBid: 2000n, referencePrice: 2000n, inferenceFee: fee, verifyFee: fee / 10n,
      orderValue: fee + fee / 10n, minOrderValue: 100000n, routingFeeMax: 0n, modelRevenueMax: 0n, txFeeReserve: 0n, requiredMaxFee: fee + fee / 10n,
    });
    const at = await client.prepareImgvidOrder({ modelId: PROJ.model_id, profileVersion: 1n, workUnits: w, prompt: 'p', guidanceMilli: 7500, priceBid: 300_000_000n });
    expect(at.quote.inferenceFee).toBe((BigInt(w) * 300_000_000n) / 1_000_000n);
  });

  it('refuses a W the pinned entry does not open', async () => {
    await expect(client.prepareImgvidOrder({ modelId: PROJ.model_id, profileVersion: 1n, workUnits: 74000, prompt: 'p', guidanceMilli: 7500 }))
      .rejects.toMatchObject({ code: 'SDK_LOCAL_IMGVID_SPEC_NOT_OPEN' });
  });
});
