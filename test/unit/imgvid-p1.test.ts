import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import {
  assembleImgvidRequest,
  checkImgvidReferenceImage10mb,
  imgvidRequestJson,
  imgvidResolveWhitelistLora,
  imgvidAllowsNullNegativePrompt,
  imgvidModelForRegistration,
  imgvidModelId,
  imgvidOrderInputIsP1,
  imgvidOrderParts,
  imgvidRefOrderInputJson,
  imgvidRegistryFromJson,
  imgvidResolveLoraChoices,
} from '../../src/imgvid';
import type { ImgvidOrderInput } from '../../src/imgvid';
import { TASK_TYPE } from '../../src/order/task-order';
import { TrueOpenClient } from '../../src/client';
import { sha256 } from '../../src/codec/hash';
import { toHex } from '../../src/util/bytes';

/**
 * The P1 image registration as published for the testnet (TrueOpen/public-model-registry
 * models/testnet/image-p1-pro6000s/registry.json, sha256 eb3ffdf7...), and the testnet video
 * registration (models/testnet/video-pro6000s/registry.json) as the regression: the P1 values
 * (a nullable negative prompt, image-10mb references, a lora block inside the base profile with
 * a registered whitelist) are read as cortex 4109bf9 reads them, and an entry without them is
 * read and written as before.
 *
 * test/fixtures/vectors/p1_mm7_anchor_tree_v21.json is wire a147c84
 * testdata/v1/task/p1_mm7_anchor_tree_v21.json: its order inputs are the P1 inputs the Worker
 * hashes into leaf 0 (input_sha256 = SHA-256 of the exact bytes).
 */
const P1_RAW = readFileSync('test/fixtures/registries/testnet_image_p1_pro6000s.json');
const P1 = JSON.parse(P1_RAW.toString('utf8'));
const VIDEO = JSON.parse(readFileSync('test/fixtures/registries/testnet_video_pro6000s.json', 'utf8'));
const V21 = JSON.parse(readFileSync('test/fixtures/vectors/p1_mm7_anchor_tree_v21.json', 'utf8'));

const P1_HASH = 'dd414c618f62c210499898aa92837237653e74c92a0fe7138f3b852148d26319';
const WATERCOLOR = 'd375ae7e68e1377305c168b0550a0fda33925421f570f87870fb19278786e9ac';
const PIXEL_ART = '4234637cb80c998f41e348e6a6cb6bc20d8d038b2b0f256b6129b3b5e353eef7';
const TOY_FACE = 'ae0aa87c559a6deb32057a25806fd266b5e6bfd0b6816d02c70c9b86cb8a62a3';
const IKEA = 'd0e5fcbe1e6e2a364011bf27a66e8a40c05d02195d3e422cc393436388b8da17';

const utf8 = (b: Uint8Array) => new TextDecoder().decode(b);

function reasonOf(f: () => unknown): string | null {
  try {
    f();
    return null;
  } catch (e) {
    const d = (e as { details?: { reason?: string; errors?: string[] } }).details;
    return d?.reason ?? d?.errors?.[0] ?? (e as { code?: string }).code ?? 'threw';
  }
}

describe('P1 registration (testnet image-p1-pro6000s, eb3ffdf7)', () => {
  it('is the published file', () => {
    expect(toHex(sha256(new Uint8Array(P1_RAW)))).toBe('eb3ffdf79d229f738002aa52d96ff3ef21421ef41217b11e511a4f904cb58062');
    expect(imgvidModelId(P1.env_class_id, P1.models['illustrious-xl'])).toBe(P1_HASH);
  });

  it('reads the P1 order_input, the embedded lora block and the whitelist', () => {
    const reg = imgvidRegistryFromJson(P1);
    const m = reg.models['illustrious-xl']!;
    expect(m.workerModel).toBe('illustrious-xl');
    expect(m.orderInput).toEqual({
      form: 'imgvid-ref-v1',
      guidanceMilliMin: 7000,
      guidanceMilliMax: 7000,
      negativePrompt: 'nullable',
      allowNullNegativePrompt: true,
      allowStrengthMilli: false,
      defaultStrengthMilli: 750,
      referenceRoles: [],
      reference: { format: 'image-10mb', width: 0, height: 0, maxBytes: 0 },
      lora: {
        form: 'imgvid-lora-v1',
        maxLoras: 4,
        scaleMilliMin: 50,
        scaleMilliMax: 1500,
        allowDefaultScale: true,
        apply: 'peft-isolated-per-order',
        file: { format: 'safetensors-lora-v1', maxBytes: 536870912, targets: {} },
      },
    });
    expect(imgvidOrderInputIsP1(m.orderInput)).toBe(true);
    expect(imgvidAllowsNullNegativePrompt(m.orderInput)).toBe(true);
    expect(m.loraWhitelist!.map((x) => [x.loraId, x.sha256, x.defaultScaleMilli, x.maxScaleMilli])).toEqual([
      ['mg_sdxl_watercolor', WATERCOLOR, 850, 1500],
      ['mg_sdxl_pixel_art', PIXEL_ART, 850, 1500],
      ['mg_sdxl_toy_face', TOY_FACE, 850, 1500],
      ['mg_sdxl_ikea_instructions', IKEA, 850, 1500],
    ]);
    // n: images per order (the 2- and 4-LoRA specs make 2 and 4 images, delivered as one multi_png JSON file)
    expect(m.specs.map((s) => [s.workUnits, s.loras, s.references, s.n])).toEqual([[750, 0, 0, 1], [850, 1, 0, 1], [1500, 2, 0, 2], [3000, 4, 0, 4]]);
  });

  it('the registry entry the registration hash pins is illustrious-xl', () => {
    expect(imgvidModelForRegistration(P1, P1_HASH).name).toBe('illustrious-xl');
  });
});

describe('P1 order inputs (cortex 4109bf9 ParseRefInput / AssembleRefRequest)', () => {
  const registered = imgvidModelForRegistration(P1, P1_HASH);
  const form = registered.model.orderInput!;
  const parts = (w: number, input: ImgvidOrderInput) => imgvidOrderParts({ registered, taskType: TASK_TYPE.IMAGE_GENERATION, workUnits: w, input });

  // The exact bytes the SDK signs for these inputs. The same strings are fed to cortex 4109bf9's
  // BuildRequest in the cross-check (audit-handoff/p1-order-path); keep them in step.
  const CASES: { name: string; w: number; input: ImgvidOrderInput; bytes: string }[] = [
    {
      name: 'text to image, null negative prompt (the registered default runs)',
      w: 750,
      input: { prompt: '1girl, solo', negativePrompt: null, seed: 42n, guidanceMilli: 7000 },
      bytes: '{"guidance_milli":7000,"loras":[],"negative_prompt":null,"prompt":"1girl, solo","reference_images":[],"seed":"42"}',
    },
    {
      name: 'text to image, empty negative prompt (none runs)',
      w: 750,
      input: { prompt: 'cat', negativePrompt: '', seed: 7n, guidanceMilli: 7000 },
      bytes: '{"guidance_milli":7000,"loras":[],"negative_prompt":"","prompt":"cat","reference_images":[],"seed":"7"}',
    },
    {
      name: 'one whitelisted LoRA at its default strength',
      w: 850,
      input: { prompt: 'a lamp', negativePrompt: null, seed: 1n, guidanceMilli: 7000, loras: [{ sha256: IKEA, scaleMilli: 850 }] },
      bytes: `{"guidance_milli":7000,"loras":[{"scale_milli":850,"sha256":"${IKEA}"}],"negative_prompt":null,"prompt":"a lamp","reference_images":[],"seed":"1"}`,
    },
    {
      name: 'four LoRAs, application order kept',
      w: 3000,
      input: {
        prompt: 'x', negativePrompt: 'blurry', seed: 9223372036854775807n, guidanceMilli: 7000,
        loras: [{ sha256: TOY_FACE, scaleMilli: 50 }, { sha256: WATERCOLOR, scaleMilli: 1500 }, { sha256: IKEA, scaleMilli: 850 }, { sha256: PIXEL_ART, scaleMilli: 1000 }],
      },
      bytes: `{"guidance_milli":7000,"loras":[{"scale_milli":50,"sha256":"${TOY_FACE}"},{"scale_milli":1500,"sha256":"${WATERCOLOR}"},{"scale_milli":850,"sha256":"${IKEA}"},{"scale_milli":1000,"sha256":"${PIXEL_ART}"}],"negative_prompt":"blurry","prompt":"x","reference_images":[],"seed":"9223372036854775807"}`,
    },
  ];
  for (const c of CASES) {
    it(`writes: ${c.name}`, () => {
      const got = parts(c.w, c.input);
      expect(utf8(got.payload)).toBe(c.bytes);
      expect(got.spec.workUnits).toBe(c.w);
    });
  }

  it('null and "" are different inputs, and both are what wire a147c84 hashes into leaf 0', () => {
    const [nul, empty] = [CASES[0]!, CASES[1]!];
    expect(nul.bytes).not.toBe(empty.bytes);
    // the vector's bytes carry the same members and values; the input hash is the SHA-256 of whichever bytes are signed
    for (const [i, c] of [[0, nul], [1, empty]] as const) {
      const v = V21.cases[i];
      expect(JSON.parse(c.bytes)).toEqual(JSON.parse(v.order_input_utf8));
      expect(toHex(sha256(new TextEncoder().encode(v.order_input_utf8)))).toBe(v.input_sha256);
    }
  });

  it('resolves whitelist LoRAs by id or hash and fills a left-out strength from the registration (850)', () => {
    expect(imgvidResolveLoraChoices(registered, [{ loraId: 'mg_sdxl_ikea_instructions' }, { sha256: WATERCOLOR, scaleMilli: 1200 }, { sha256: PIXEL_ART.toUpperCase() }]))
      .toEqual([{ sha256: IKEA, scaleMilli: 850 }, { sha256: WATERCOLOR, scaleMilli: 1200 }, { sha256: PIXEL_ART, scaleMilli: 850 }]);
    expect(reasonOf(() => imgvidResolveLoraChoices(registered, [{ loraId: 'mg_sdxl_lcm' }]))).toBe('lora_not_whitelisted');
    expect(reasonOf(() => imgvidResolveLoraChoices(registered, [{ sha256: 'ef'.repeat(32) }]))).toBe('lora_not_whitelisted');
    expect(reasonOf(() => imgvidResolveLoraChoices(registered, [{ loraId: 'mg_sdxl_watercolor', sha256: IKEA }]))).toBe('lora_not_whitelisted');
    // a given strength is never replaced by the default: 0 and negative are refused, only a left-out one is filled
    const wl = { whitelist: registered.model.loraWhitelist, lora: registered.model.orderInput!.lora, modelNames: ['illustrious-xl'] };
    expect(imgvidResolveWhitelistLora(wl, IKEA, undefined)).toEqual({ scaleMilli: 850 });
    expect(imgvidResolveWhitelistLora(wl, IKEA, 0)).toEqual({ reason: 'lora_scale_range' });
    expect(imgvidResolveWhitelistLora(wl, IKEA, -5)).toEqual({ reason: 'lora_scale_range' });
    expect(imgvidResolveWhitelistLora(wl, IKEA, 1600)).toEqual({ reason: 'lora_weight_exceeds_max' });
    expect(reasonOf(() => parts(850, { prompt: 'a', negativePrompt: null, seed: 1n, guidanceMilli: 7000, loras: imgvidResolveLoraChoices(registered, [{ loraId: 'mg_sdxl_ikea_instructions', scaleMilli: 0 }]) }))).toBe('lora_scale_range');
  });

  it('refuses what cortex refuses, with its reason', () => {
    const base: ImgvidOrderInput = { prompt: 'a', negativePrompt: null, seed: 1n, guidanceMilli: 7000 };
    expect(reasonOf(() => parts(750, { ...base, guidanceMilli: 6500 }))).toBe('guidance_range');
    // allow_strength_milli is false in this registration: strength_milli is not a member
    expect(reasonOf(() => parts(750, { ...base, strengthMilli: 750 }))).toBe('unknown_key');
    expect(reasonOf(() => parts(750, { ...base, prompt: '' }))).toBe('prompt_empty');
    expect(reasonOf(() => parts(850, { ...base, loras: [{ sha256: IKEA, scaleMilli: 1600 }] }))).toBe('lora_scale_range');
    expect(reasonOf(() => parts(850, { ...base, loras: [{ sha256: IKEA, scaleMilli: 49 }] }))).toBe('lora_scale_range');
    expect(reasonOf(() => parts(850, { ...base, loras: [{ sha256: 'ef'.repeat(32), scaleMilli: 800 }] }))).toMatch(/lora_not_whitelisted/);
    expect(reasonOf(() => parts(1500, { ...base, loras: [{ sha256: IKEA, scaleMilli: 800 }, { sha256: IKEA, scaleMilli: 900 }] }))).toBe('lora_duplicate');
    expect(reasonOf(() => parts(850, base))).toBe('lora_count');
    expect(reasonOf(() => parts(750, { ...base, loras: [{ sha256: IKEA, scaleMilli: 850 }] }))).toBe('lora_count');
    // no spec takes a reference image
    expect(reasonOf(() => parts(750, { ...base, referenceImages: [new Uint8Array([1])] }))).toBe('reference_count');
    // the writer's own P1 rules (the form, without a spec)
    const one = pngHeader(64, 64);
    expect(reasonOf(() => imgvidRefOrderInputJson({ ...base, referenceImages: [one, one] }, form))).toBe('mask_not_supported');
    const withStrength = { ...form, allowStrengthMilli: true };
    expect(reasonOf(() => imgvidRefOrderInputJson({ ...base, strengthMilli: 750 }, withStrength))).toBe('strength_milli_requires_reference_image');
    expect(reasonOf(() => imgvidRefOrderInputJson({ ...base, referenceImages: [one], strengthMilli: 0 }, withStrength))).toBe('strength_range');
    expect(reasonOf(() => imgvidRefOrderInputJson({ ...base, referenceImages: [one], strengthMilli: 1001 }, withStrength))).toBe('strength_range');
    expect(imgvidRefOrderInputJson({ ...base, referenceImages: [one], strengthMilli: 500 }, withStrength)).toMatch(/"seed":"1","strength_milli":500}$/);
  });

  it('image-10mb references: PNG, JPEG and WebP headers within 2048 x 2048 and 10 MiB', () => {
    expect(checkImgvidReferenceImage10mb(pngHeader(96, 64), 0, 0, 0)).toBeUndefined();
    expect(checkImgvidReferenceImage10mb(pngHeader(2049, 64), 0, 0, 0)).toMatch(/out of bounds/);
    expect(checkImgvidReferenceImage10mb(jpegHeader(640, 480), 0, 0, 0)).toBeUndefined();
    expect(checkImgvidReferenceImage10mb(jpegHeader(640, 4000), 0, 0, 0)).toMatch(/out of bounds/);
    expect(checkImgvidReferenceImage10mb(new Uint8Array(0), 0, 0, 0)).toMatch(/out of bounds/);
    expect(checkImgvidReferenceImage10mb(pngHeader(96, 64), 0, 0, 10)).toMatch(/out of bounds/);
    expect(checkImgvidReferenceImage10mb(new TextEncoder().encode('GIF89a......'), 0, 0, 0)).toMatch(/unsupported/);
  });
});

describe('the testnet video registration is read and written as before', () => {
  const hash = imgvidModelId(VIDEO.env_class_id, VIDEO.models['wan22-i2v-a14b']);
  const registered = imgvidModelForRegistration(VIDEO, hash);
  const form = registered.model.orderInput!;

  it('its order_input has none of the P1 members', () => {
    expect(form).toEqual({
      form: 'imgvid-ref-v1', guidanceMilliMin: 1000, guidanceMilliMax: 1000, negativePrompt: 'empty',
      reference: { format: 'png-rgb8', width: 832, height: 480, maxBytes: 2900000 },
    });
    expect(imgvidOrderInputIsP1(form)).toBe(false);
    expect(imgvidAllowsNullNegativePrompt(form)).toBe(false);
    expect(registered.model.loraWhitelist).toBeUndefined();
    expect(registered.model.workerModel).toBeUndefined();
  });

  it('refuses the P1 additions as before', () => {
    const base: ImgvidOrderInput = { prompt: 'a', negativePrompt: '', seed: 1n, guidanceMilli: 1000 };
    expect(reasonOf(() => imgvidRefOrderInputJson({ ...base, negativePrompt: null }, form))).toBe('wrong_type');
    expect(reasonOf(() => imgvidRefOrderInputJson({ ...base, strengthMilli: 500 }, form))).toBe('unknown_key');
    expect(reasonOf(() => imgvidRefOrderInputJson({ ...base, loras: [{ sha256: IKEA, scaleMilli: 850 }] }, form))).toBe('unknown_key');
    expect(reasonOf(() => imgvidRefOrderInputJson({ ...base, negativePrompt: 'x' }, form))).toBe('negative_prompt_not_empty');
    expect(reasonOf(() => imgvidResolveLoraChoices(registered, [{ loraId: 'x' }]))).toBe('unknown_key');
    expect(imgvidRefOrderInputJson(base, form)).toBe('{"guidance_milli":1000,"negative_prompt":"","prompt":"a","reference_images":[],"seed":"1"}');
  });
});

/** A PNG signature and IHDR of the given size (enough for the image-10mb header rule). */
function pngHeader(w: number, h: number): Uint8Array {
  const ihdr = new Uint8Array(13);
  const dv = new DataView(ihdr.buffer);
  dv.setUint32(0, w);
  dv.setUint32(4, h);
  ihdr.set([8, 2, 0, 0, 0], 8);
  const type = new TextEncoder().encode('IHDR');
  const out = new Uint8Array(8 + 4 + 4 + 13 + 4);
  out.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], 0);
  new DataView(out.buffer).setUint32(8, 13);
  out.set(type, 12);
  out.set(ihdr, 16);
  new DataView(out.buffer).setUint32(29, crc32(new Uint8Array([...type, ...ihdr])));
  return out;
}

/**
 * SOI, a JFIF APP0 segment and a baseline 8-bit one-component SOF0 frame header of the given size.
 * With the JFIF APP0, Go's image/jpeg DecodeConfig (cortex/nexus) stops at SOF0 and returns the size,
 * so this header-only file is accepted there too.
 */
function jpegHeader(w: number, h: number): Uint8Array {
  return new Uint8Array([
    0xff, 0xd8,
    0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
    0xff, 0xc0, 0x00, 0x0b, 0x08, h >> 8, h & 255, w >> 8, w & 255, 0x01, 0x01, 0x11, 0x00,
  ]);
}

function crc32(b: Uint8Array): number {
  let c = 0xffffffff;
  for (const x of b) {
    c ^= x;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  }
  return (c ^ 0xffffffff) >>> 0;
}

describe('P1 multi-image specs (n > 1)', () => {
  const TASK = 'ab'.repeat(32);
  const base: ImgvidOrderInput = { prompt: 'p', negativePrompt: null, seed: 3n, guidanceMilli: 7000 };
  const two: ImgvidOrderInput = { ...base, loras: [{ sha256: WATERCOLOR, scaleMilli: 850 }, { sha256: PIXEL_ART, scaleMilli: 850 }] };

  it('the full request carries n only above 1, as cortex MarshalJSON writes it', () => {
    const one = assembleImgvidRequest({ registryJson: P1, registrationHash: P1_HASH, taskType: TASK_TYPE.IMAGE_GENERATION, workUnits: 850, taskId: TASK, input: { ...base, loras: [{ sha256: IKEA, scaleMilli: 850 }] } }).request;
    expect(one.n).toBeUndefined();
    expect(imgvidRequestJson(one)).not.toMatch(/"n":/);
    const req = assembleImgvidRequest({ registryJson: P1, registrationHash: P1_HASH, taskType: TASK_TYPE.IMAGE_GENERATION, workUnits: 1500, taskId: TASK, input: two }).request;
    expect(req.n).toBe(2);
    expect(imgvidRequestJson(req)).toMatch(/"model":"illustrious-xl","n":2,"negative_prompt":null,/);
  });

  // prepareImgvidOrder on the P1 registration, with the chain/manifest lookup replaced by the parsed registry
  const registered = imgvidModelForRegistration(P1, P1_HASH);
  const client = new TrueOpenClient({
    chainId: 'trueopen-testnet-1', userAddress: 'trueopen1jah6xx0ve056wgl3cxlxhe393ywwwyuamfl037',
    wallet: { signTypedData: async () => new Uint8Array(65) }, chain: {} as never, ingressTransport: {} as never,
  });
  (client as unknown as { imgvidRegistration: unknown }).imgvidRegistration = async () => ({
    manifest: { raw: { pricing_profile: { initial_output_price: 55_000_000n, min_order_value: 1000n, verify_ratio_bps: 1000n } } }, taskTypes: ['IMAGE_GENERATION'], registered, registryJson: P1,
    openSpecs: registered.model.specs.filter((s) => s.workUnits !== undefined),
  });
  const order = (w: number, extra: Record<string, unknown>) =>
    client.prepareImgvidOrder({ modelId: 'm', profileVersion: 1n, workUnits: w, prompt: 'p', priceBid: 55_000_000n, ...extra } as never);

  it('prepareImgvidOrder refuses the 2- and 4-image specs (their multi_png result cannot be fetched yet) and keeps 0/1 LoRA', async () => {
    await expect(order(1500, { loras: [{ loraId: 'mg_sdxl_watercolor' }, { loraId: 'mg_sdxl_pixel_art' }] }))
      .rejects.toMatchObject({ code: 'SDK_LOCAL_IMGVID_SPEC_NOT_OPEN', message: expect.stringMatching(/makes 2 images/) });
    await expect(order(3000, {})).rejects.toMatchObject({ code: 'SDK_LOCAL_IMGVID_SPEC_NOT_OPEN' });
    const a = await order(750, {});
    expect(a.input.negativePrompt).toBeNull();
    const b = await order(850, { loras: [{ loraId: 'mg_sdxl_ikea_instructions' }] });
    expect(b.input.loras).toEqual([{ sha256: IKEA, scaleMilli: 850 }]);
    // a given 0 is the caller's strength, refused, not the whitelist default
    await expect(order(850, { loras: [{ loraId: 'mg_sdxl_ikea_instructions', scaleMilli: 0 }] })).rejects.toMatchObject({ code: 'SDK_LOCAL_IMGVID_INPUT_INVALID' });
  });

  it('an entry that is both "empty" and allow_null writes "" for a left-out negative prompt', async () => {
    const emptyForm = { ...registered.model.orderInput!, negativePrompt: 'empty' as const, allowNullNegativePrompt: true };
    expect(imgvidAllowsNullNegativePrompt(emptyForm)).toBe(true);
    const reg2 = { ...registered, model: { ...registered.model, orderInput: emptyForm } };
    (client as unknown as { imgvidRegistration: unknown }).imgvidRegistration = async () => ({
      manifest: { raw: { pricing_profile: { initial_output_price: 55_000_000n, min_order_value: 1000n, verify_ratio_bps: 1000n } } }, taskTypes: ['IMAGE_GENERATION'], registered: reg2, registryJson: P1,
      openSpecs: reg2.model.specs.filter((s) => s.workUnits !== undefined),
    });
    const got = await order(750, {});
    expect(got.input.negativePrompt).toBe('');
  });
});
