import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { sha256 } from '../../src/codec/hash';
import { canonicalJsonBytes, parseStrictJson } from '../../src/codec/canonical-json';
import { fromHex, toHex } from '../../src/util/bytes';
import { hash32Text } from '../../src/codec/hash32';
import { diffusionGenerationParams } from '../../src/order/task-order-input';
import { TASK_TYPE } from '../../src/order/task-order';
import { imgvidModelId, imgvidModelForRegistration } from '../../src/imgvid/assemble';
import { imgvidRegistryFromJson } from '../../src/imgvid/request';
import {
  SPEECH_TASK_TYPE, parseSpeechOrderInput, speechOrderInputJson, speechRequestFor, speechRequestJson, assembleSpeechRequest,
  speechModelForRegistration, speechModelFromEntry, speechSpecForPhonemes, speechUnits, speechOrderParts,
  speechWavSampleFrames, speechWavHeader, speechFileLeafHash, speechLeafCount, checkSpeechDeliveredFile, verifySpeechDeliveredFile,
} from '../../src/imgvid/speech';
import { ManifestSource } from '../../src/manifest/manifest-source';
import { diffusionModelManifestHash } from '../../src/manifest/model-manifest';
import type { ProfileManifestState } from '../../src/manifest/model-manifest';
import { TrueOpenClient } from '../../src/client';

/** Anchor: wire testdata/v1/task/anchor_speech_v1.json (docs/ANCHOR_SPEECH_GENERATION_V1.md). */
const A = JSON.parse(readFileSync('third_party/wire/testdata/v1/task/anchor_speech_v1.json', 'utf8'));
const P = JSON.parse(readFileSync('third_party/wire/testdata/v1/hub/model_profile_diffusion_v1.json', 'utf8'));
const REGISTRY = JSON.parse(A.registry_file_utf8);
const ID = Object.fromEntries(A.model_ids.map((r: { entry: string; model_id_hex: string }) => [r.entry, r.model_id_hex])) as Record<string, string>;
const INPUT = Object.fromEntries(A.input_cases.map((c: { name: string; input_hex: string }) => [c.name, fromHex(c.input_hex)])) as Record<string, Uint8Array>;
const code = (k: string) => expect.objectContaining({ code: k });

describe('speech registry entry (§2)', () => {
  it('recomputes every model id of the vector registry', () => {
    expect(toHex(sha256(new TextEncoder().encode(A.registry_file_utf8)))).toBe(A.registry_sha256_hex);
    for (const row of A.model_ids) expect(imgvidModelId(row.env_class_id, REGISTRY.models[row.entry]), row.entry).toBe(row.model_id_hex);
  });

  it('reads the speech entry and leaves it out of the image/video models', () => {
    const r = speechModelForRegistration(REGISTRY, ID['speech-k']!);
    expect(r.name).toBe('speech-k');
    expect(r.model).toMatchObject({ kind: 'speech', input: 'phonemes', sampleRate: 24000, channels: 1, chunkSamples: 4, voices: ['af_heart', 'bm_george'] });
    expect(r.model.specs).toEqual([
      { maxUnits: 8, batchCap: 1, workUnits: 50 }, { maxUnits: 16, batchCap: 1, workUnits: 80 }, { maxUnits: 32, batchCap: 1 }, { maxUnits: 64, batchCap: 1, workUnits: 200 },
    ]);
    // A registry that holds a speech entry still serves its image entry, and each reader refuses the other kind.
    expect(Object.keys(imgvidRegistryFromJson(REGISTRY).models)).toEqual(['image-a']);
    expect(imgvidModelForRegistration(REGISTRY, ID['image-a']!).name).toBe('image-a');
    expect(() => imgvidModelForRegistration(REGISTRY, ID['speech-k']!)).toThrow(code('SDK_LOCAL_IMGVID_MODEL_NOT_REGISTERED'));
    expect(() => speechModelForRegistration(REGISTRY, ID['image-a']!)).toThrow(code('SDK_LOCAL_SPEECH_MODEL_NOT_REGISTERED'));
    expect(() => speechModelForRegistration(REGISTRY, 'ab'.repeat(32))).toThrow(code('SDK_LOCAL_SPEECH_MODEL_NOT_REGISTERED'));
  });

  it('refuses a malformed speech entry', () => {
    const base = REGISTRY.models['speech-k'];
    const bad = (patch: (e: Record<string, any>) => void) => {
      const e = JSON.parse(JSON.stringify(base));
      patch(e);
      return () => speechModelFromEntry('x', e);
    };
    for (const patch of [
      (e: any) => { e.kind = 'image'; },
      (e: any) => { e.speech.input = 'text'; },
      (e: any) => { e.speech.voices = []; },
      (e: any) => { e.speech.voices = ['a', 'a']; },
      (e: any) => { e.speech.alphabet = ''; },
      (e: any) => { e.speech.chunk_samples = 0; },
      (e: any) => { e.speech.sample_rate = 24000.5; },
      (e: any) => { e.specs = []; },
      (e: any) => { e.specs[1].max_units = 8; },
      (e: any) => { e.specs[1].work_units = 50; },
      (e: any) => { delete e.specs[0].batch_cap; },
    ]) expect(bad(patch)).toThrow(code('SDK_LOCAL_SPEECH_REGISTRY_INVALID'));
  });
});

describe('speech order input (§3)', () => {
  it('reads every input case as the contract does', () => {
    const reasons = new Set<string>();
    for (const c of A.input_cases) {
      const bytes = fromHex(c.input_hex);
      expect(toHex(sha256(bytes)), c.name).toBe(c.input_hash_hex);
      const got = parseSpeechOrderInput(bytes);
      expect(got.ok, c.name).toBe(c.valid);
      if (!got.ok) {
        expect(got.reason, c.name).toBe(c.reason);
        reasons.add(got.reason);
      }
    }
    expect([...reasons].sort()).toEqual(['duplicate_key', 'invalid_utf8', 'missing_key', 'not_json', 'not_object', 'phonemes_empty', 'seed_format', 'seed_range', 'unknown_key', 'voice_empty', 'wrong_type']);
  });

  it('nesting deeper than 64 is not_json, and very deep nesting does not overflow the stack (audit 2026-12-08 round 3 S5)', () => {
    const enc = (s: string) => new TextEncoder().encode(s);
    const nest = (n: number) => '['.repeat(n) + ']'.repeat(n);
    expect(parseSpeechOrderInput(enc(`{"phonemes":${nest(63)}}`))).not.toMatchObject({ reason: 'not_json' });
    expect(parseSpeechOrderInput(enc(`{"phonemes":${nest(64)}}`))).toMatchObject({ ok: false, reason: 'not_json' });
    expect(parseSpeechOrderInput(enc(nest(200_000)))).toMatchObject({ ok: false, reason: 'not_json' });
  });

  it('writes the compact form and reads it back', () => {
    const input = { phonemes: 'həlˈɔ', voice: 'af_heart', seed: 42n };
    const json = speechOrderInputJson(input);
    expect(json).toBe(A.input_cases.find((c: { name: string }) => c.name === 'valid_compact').input_utf8);
    expect(parseSpeechOrderInput(new TextEncoder().encode(json))).toEqual({ ok: true, input });
    const hard = { phonemes: 'h"\\\n\u{1D11E}', voice: 'v', seed: (1n << 63n) - 1n };
    expect(parseSpeechOrderInput(new TextEncoder().encode(speechOrderInputJson(hard)))).toEqual({ ok: true, input: hard });
  });

  it('refuses to write an input a reader would refuse', () => {
    const ok = { phonemes: 'h', voice: 'v', seed: 1n };
    const reason = (i: unknown) => { try { speechOrderInputJson(i as never); } catch (e) { return (e as { details?: { reason?: string } }).details?.reason; } return undefined; };
    expect(reason({ ...ok, phonemes: '' })).toBe('phonemes_empty');
    expect(reason({ ...ok, voice: '' })).toBe('voice_empty');
    expect(reason({ ...ok, seed: 1n << 63n })).toBe('seed_range');
    expect(reason({ ...ok, seed: -1n })).toBe('seed_range');
    expect(reason({ ...ok, seed: 1 })).toBe('wrong_type');
    expect(reason({ ...ok, phonemes: 'h\ud834' })).toBe('invalid_utf8');
    expect(() => speechOrderInputJson({ ...ok, voice: '' })).toThrow(code('SDK_LOCAL_SPEECH_INPUT_INVALID'));
  });
});

describe('speech checker request (§4)', () => {
  const parsed = (name: string) => {
    const r = parseSpeechOrderInput(INPUT[name]!);
    if (!r.ok) throw new Error(`${name}: ${r.reason}`);
    return r.input;
  };

  it('builds every request case, or names its refusal', () => {
    const reasons = new Set<string>();
    for (const c of A.request_cases) {
      const p = { registryJson: REGISTRY, registrationHash: c.registration_hash_hex, taskType: c.task_type as string, workUnits: c.max_output_tokens as number, taskId: c.task_id_hex as string, input: parsed(c.input_case) };
      const got = speechRequestFor(p);
      if (c.request_json === null) {
        expect(got, c.name).toEqual({ ok: false, reason: c.reason });
        reasons.add(c.reason);
        expect(() => assembleSpeechRequest(p), c.name).toThrow(code('SDK_LOCAL_SPEECH_REQUEST_INVALID'));
        continue;
      }
      expect(got.ok, c.name).toBe(true);
      if (!got.ok) continue;
      expect(speechRequestJson(got.request), c.name).toBe(c.request_json);
      expect(got.units, c.name).toBe(c.units);
      expect(speechUnits(p.input.phonemes), c.name).toBe(c.units);
      expect(assembleSpeechRequest({ ...p, taskId: `0x${c.task_id_hex}`, taskType: SPEECH_TASK_TYPE }).request, c.name).toEqual(got.request);
      // The order must name the tier the SDK would pick.
      expect(speechSpecForPhonemes(got.model.model, p.input.phonemes)?.workUnits, c.name).toBe(c.max_output_tokens);
    }
    expect([...reasons].sort()).toEqual(['length_not_in_spec', 'phoneme_not_in_alphabet', 'spec_does_not_match_task_type', 'voice_not_registered', 'work_units_not_registered']);
  });

  it('counts a code point outside the Basic Multilingual Plane as one unit', () => {
    const p = parsed('valid_non_bmp_length_8').phonemes;
    expect(p.length).toBe(10);
    expect(speechUnits(p)).toBe(8);
  });

  it('picks the smallest open tier that fits, skipping an unopened one', () => {
    const model = speechModelForRegistration(REGISTRY, ID['speech-k']!).model;
    const w = (n: number) => speechSpecForPhonemes(model, 'h'.repeat(n))?.workUnits;
    expect([1, 8, 9, 16, 17, 32, 33, 64, 65].map(w)).toEqual([50, 50, 80, 80, 200, 200, 200, 200, undefined]);
  });
});

describe('speechOrderParts', () => {
  const registered = speechModelForRegistration(REGISTRY, ID['speech-k']!);
  const input = { phonemes: 'həlˈɔ, wɛ', voice: 'bm_george', seed: 7n };

  it('builds the input bytes and the generation params of the tier that fits', () => {
    const parts = speechOrderParts({ registered, input });
    expect(parts.taskType).toBe(8);
    expect(TASK_TYPE.SPEECH_GENERATION).toBe(8);
    expect(parts.spec).toEqual({ maxUnits: 16, batchCap: 1, workUnits: 80 });
    expect(parts.units).toBe(9);
    expect(parseSpeechOrderInput(parts.payload)).toEqual({ ok: true, input });
    expect(parts.generationParams).toEqual(diffusionGenerationParams(80n));
    expect(parts.inputMediaType).toBe('application/json');
    expect(speechOrderParts({ registered, input, workUnits: 80n }).spec).toEqual(parts.spec);
  });

  it('matches the generation params vector', () => {
    const want = JSON.parse(A.vectors.find((v: { name: string }) => v.name === 'generation_params_speech').payload_utf8);
    expect(want.task_type).toBe('SPEECH_GENERATION');
    const g = diffusionGenerationParams(BigInt(want.max_output_tokens));
    const d = g.decodingParams;
    expect({
      max_output_tokens: Number(g.maxOutputTokens), max_output_duration: Number(g.maxOutputDuration),
      decoding_params: {
        frequency_penalty_milli: d.frequencyPenaltyMilli, presence_penalty_milli: d.presencePenaltyMilli, repetition_penalty_ppm: d.repetitionPenaltyPpm,
        sampling_enabled: d.samplingEnabled, seed: Number(d.seed), stop_sequences: d.stopSequences, stop_token_ids: d.stopTokenIds,
        temperature_milli: d.temperatureMilli, top_k: d.topK, top_p_ppm: d.topPPpm,
      },
    }).toEqual({ max_output_tokens: want.max_output_tokens, max_output_duration: want.max_output_duration, decoding_params: want.decoding_params });
  });

  it('refuses what the registry refuses, in the contract\'s order', () => {
    const reason = (p: Parameters<typeof speechOrderParts>[0]) => { try { speechOrderParts(p); } catch (e) { return (e as { details?: { reason?: string } }).details?.reason; } return undefined; };
    expect(reason({ registered, input, workUnits: 999 })).toBe('work_units_not_registered');
    expect(reason({ registered, input, workUnits: 50 })).toBe('length_not_in_spec');
    expect(reason({ registered, input, workUnits: 200 })).toBe('length_not_in_spec');
    expect(reason({ registered, input: { ...input, voice: 'zz' } })).toBe('voice_not_registered');
    expect(reason({ registered, input: { ...input, phonemes: 'x' } })).toBe('phoneme_not_in_alphabet');
    expect(reason({ registered, input: { ...input, phonemes: 'h'.repeat(65) } })).toBe('length_not_in_spec');
    // Voice and alphabet come before length, also for an input longer than every tier.
    expect(reason({ registered, input: { ...input, voice: 'zz', phonemes: 'h'.repeat(65) } })).toBe('voice_not_registered');
    expect(() => speechOrderParts({ registered, input: { ...input, phonemes: '' } })).toThrow(code('SDK_LOCAL_SPEECH_INPUT_INVALID'));
  });
});

describe('canonical WAV and the file leaf (§5)', () => {
  it('accepts exactly the canonical WAV files', () => {
    for (const c of A.wav_cases) {
      const file = fromHex(c.file_hex);
      const frames = speechWavSampleFrames(file, c.channels, c.sample_rate);
      expect(frames !== undefined, c.name).toBe(c.valid);
      if (!c.valid) continue;
      expect(frames, c.name).toBe(c.sample_frames);
      expect(toHex(speechWavHeader(c.channels, c.sample_rate, file.length - 44)), c.name).toBe(c.header_hex);
    }
  });

  it('links the file to the anchor root in the tree sized by the sample count', () => {
    const model = speechModelForRegistration(REGISTRY, ID['speech-k']!).model;
    for (const c of A.file_path_cases) {
      const file = fromHex(c.file_hex);
      expect(model.chunkSamples, c.name).toBe(c.chunk_samples);
      expect(speechLeafCount(c.sample_frames, c.chunk_samples), c.name).toBe(c.leaf_count);
      expect(toHex(speechFileLeafHash(c.task_id_hex, sha256(file))), c.name).toBe(c.file_leaf_hash_hex);
      const p = { model, requestId: c.task_id_hex as string, root: c.anchor_root_hex as string, file, path: c.output_file_path_hex as string[] };
      expect(checkSpeechDeliveredFile(p), c.name).toEqual({ ok: true, sampleFrames: c.sample_frames, fileSha256: c.file_sha256_hex });
      expect(verifySpeechDeliveredFile({ ...p, root: `0x${c.anchor_root_hex}`, path: p.path.map((h) => fromHex(h)) }).sampleFrames, c.name).toBe(c.sample_frames);
      // Another request, a changed sibling, a changed sample, another chunk size (so another tree size) or a longer path.
      const flipped = file.slice();
      flipped[flipped.length - 1] = flipped[flipped.length - 1]! ^ 1;
      const badPath = [p.path[0]!.replace(/^./, (ch) => (ch === '0' ? '1' : '0')), ...p.path.slice(1)];
      expect(checkSpeechDeliveredFile({ ...p, requestId: 'f'.repeat(64) }).ok, c.name).toBe(false);
      expect(checkSpeechDeliveredFile({ ...p, path: badPath }).ok, c.name).toBe(false);
      expect(checkSpeechDeliveredFile({ ...p, file: flipped }).ok, c.name).toBe(false);
      expect(checkSpeechDeliveredFile({ ...p, path: [...p.path, p.path[0]!] }).ok, c.name).toBe(false);
      expect(checkSpeechDeliveredFile({ ...p, model: { ...model, sampleRate: 22050 } }).ok, c.name).toBe(false);
      expect(() => verifySpeechDeliveredFile({ ...p, file: flipped }), c.name).toThrow(code('DATA_SPEECH_FILE_MISMATCH'));
    }
  });
});

describe('TrueOpenClient.prepareSpeechOrder', () => {
  // A speech profile: the diffusion profile vector's manifest with the speech registry entry pinned.
  const PROJ = P.projection;
  const speechId = `0x${ID['speech-k']}`;
  const registryBytes = new TextEncoder().encode(A.registry_file_utf8);
  const doc = parseStrictJson(new TextEncoder().encode(P.vectors.find((v: { name: string }) => v.name === 'diffusion_model_manifest_v1').payload_utf8)) as any;
  doc.ivc_registry = { ...doc.ivc_registry, registry_sha256: hash32Text(sha256(registryBytes)), entry: 'speech-k', model_id: speechId, env_class_id: REGISTRY.env_class_id };
  doc.verification_profile.evidence_schema.required_infer_evidence[0].registration_hash = speechId;
  doc.profile_spec.task_types = ['SPEECH_GENERATION'];
  doc.model_config_summary.modality = ['AUDIO'];
  const manifestBytes = canonicalJsonBytes(doc);
  const state: ProfileManifestState = {
    modelId: PROJ.model_id, profileVersion: 1n, manifestHash: hash32Text(diffusionModelManifestHash(manifestBytes)), manifestUri: PROJ.manifest_uri,
    previousProfileVersion: 0n, tokenizerHash: PROJ.tokenizer_hash, schemaHash: PROJ.schema_hash, runtimeClass: PROJ.runtime_class,
    requiredTopK: 0n, taskTypes: ['SPEECH_GENERATION'], generationType: PROJ.generation_type, resourceTier: BigInt(PROJ.resource_tier),
    minStake: BigInt(PROJ.min_stake.amount), challengeOpenWindowBlocks: BigInt(PROJ.challenge_open_window_blocks),
    pricing: { initialOutputPrice: 2000n, minOrderValue: 100000n, verifyRatioBps: 1000n },
    registrationDigest: '', proposerAddress: P.proposer_address, registrationHash: speechId,
  };
  const bodies: Record<string, Uint8Array> = { [PROJ.manifest_uri]: manifestBytes, [doc.ivc_registry.registry_uri]: registryBytes };
  const make = (s: ProfileManifestState) => new TrueOpenClient({
    chainId: 'trueopen-localnet-1', userAddress: 'trueopen1jah6xx0ve056wgl3cxlxhe393ywwwyuamfl037',
    wallet: { signTypedData: async () => new Uint8Array(65) }, chain: {} as never, ingressTransport: {} as never,
    manifestSource: new ManifestSource({
      reader: { getProfileManifestState: async () => s },
      fetcher: async (url) => { const b = bodies[url]; if (b === undefined) throw new Error(url); return b; },
    }),
  });
  const client = make(state);

  it('lists the open tiers and prepares a speech order, picking W and drawing the seed', async () => {
    const reg = await client.speechRegistration(PROJ.model_id, 1n);
    expect(reg.registered.name).toBe('speech-k');
    expect(reg.openSpecs.map((s) => [s.maxUnits, s.workUnits])).toEqual([[8, 50], [16, 80], [64, 200]]);
    const parts = await client.prepareSpeechOrder({ modelId: PROJ.model_id, profileVersion: 1n, phonemes: 'həlˈɔ, wɛ', voice: 'af_heart' });
    expect(parts.taskType).toBe(8);
    expect(parts.generationParams.maxOutputTokens).toBe(80n);
    expect(parts.generationParams.maxOutputDuration).toBe(800n);
    expect(parts.input.seed >= 0n && parts.input.seed < 1n << 63n).toBe(true);
    expect(parseSpeechOrderInput(parts.payload)).toEqual({ ok: true, input: parts.input });
    // Quoted as image/video orders are (OrderQuote, at the profile's reference price), in work units.
    expect(parts.quote).toEqual({
      workUnits: 80n, maxOutputTokens: 80n, priceBid: 2000n, referencePrice: 2000n, inferenceFee: 0n, verifyFee: 0n, orderValue: 0n, minOrderValue: 100000n,
      routingFeeMax: 0n, modelRevenueMax: 0n, txFeeReserve: 0n, requiredMaxFee: 0n,
    });
    const at = await client.prepareSpeechOrder({ modelId: PROJ.model_id, profileVersion: 1n, phonemes: 'h', voice: 'af_heart', seed: 5n, priceBid: 300_000_000n });
    expect(at.input.seed).toBe(5n);
    expect(at.quote).toMatchObject({ workUnits: 50n, inferenceFee: 15000n, verifyFee: 1500n, orderValue: 16500n });
  });

  it('refuses what the registration refuses', async () => {
    const call = (o: Partial<Parameters<typeof client.prepareSpeechOrder>[0]>) =>
      client.prepareSpeechOrder({ modelId: PROJ.model_id, profileVersion: 1n, phonemes: 'h', voice: 'af_heart', ...o });
    await expect(call({ voice: 'nobody' })).rejects.toMatchObject({ code: 'SDK_LOCAL_SPEECH_REQUEST_INVALID', details: { reason: 'voice_not_registered' } });
    await expect(call({ phonemes: 'h'.repeat(65) })).rejects.toMatchObject({ details: { reason: 'length_not_in_spec' } });
    await expect(call({ workUnits: 80 })).rejects.toMatchObject({ details: { reason: 'length_not_in_spec' } });
    await expect(call({ phonemes: '' })).rejects.toMatchObject({ code: 'SDK_LOCAL_SPEECH_INPUT_INVALID' });
    // An image profile is not a speech registration, and a speech profile is not an image/video one.
    await expect(client.imgvidRegistration(PROJ.model_id, 1n)).rejects.toMatchObject({ code: 'IVC_REGISTRY_UNAVAILABLE' });
  });
});
