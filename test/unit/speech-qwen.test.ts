import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { fromHex, toHex } from '../../src/util/bytes';
import { speechModelForRegistration, speechWavSampleFrames, speechFramesWithinCap, speechLeafCount, speechFileLeafHash, checkSpeechDeliveredFile } from '../../src/imgvid/speech';
import { imgvidRootFromPath } from '../../src/imgvid/merkle';
import { sha256 } from '../../src/codec/hash';
import {
  parseSpeechTextOrderInput, speechTextRequestFor, speechTextRequestJson, speechTextUnits, speechTextOrderInputJson,
  speechTextOrderParts, encodeVoicePrompt, decodeVoicePrompt, base64Encode, base64DecodeCanonical, bf16Bits,
} from '../../src/imgvid/speech-qwen';
import type { SpeechTextForm } from '../../src/imgvid/speech-qwen';

/** Draft vectors of the Qwen3-TTS text input forms (wire docs/ANCHOR_SPEECH_GENERATION_V1.md §2–4). */
const A = JSON.parse(readFileSync('test/fixtures/anchor_speech_qwen3tts_v1.json', 'utf8'));
const REGISTRY = JSON.parse(A.registry_file_utf8);
const ID = Object.fromEntries(A.model_ids.map((r: { entry: string; model_id_hex: string }) => [r.entry, r.model_id_hex])) as Record<string, string>;
const INPUT = Object.fromEntries(A.input_cases.map((c: { name: string; input_hex: string }) => [c.name, fromHex(c.input_hex)])) as Record<string, Uint8Array>;
const canon = (s: string) => JSON.stringify(sortKeys(JSON.parse(s)));
function sortKeys(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(sortKeys);
  if (v !== null && typeof v === 'object') return Object.fromEntries(Object.keys(v as object).sort().map((k) => [k, sortKeys((v as Record<string, unknown>)[k])]));
  return v;
}

describe('qwen speech entries (§2)', () => {
  it('reads the three text-form entries', () => {
    expect(speechModelForRegistration(REGISTRY, ID['q-custom']!).model).toMatchObject({ input: 'qwen-custom', voices: ['Ryan', 'Vivian'], instructMax: 12 });
    expect(speechModelForRegistration(REGISTRY, ID['q-custom']!).model.languages).toContain('English');
    expect(speechModelForRegistration(REGISTRY, ID['q-design']!).model).toMatchObject({ input: 'qwen-design', voices: [], alphabet: '' });
    expect(speechModelForRegistration(REGISTRY, ID['q-clone']!).model.voiceProfile).toEqual({
      spkEmbDim: 4, spkEmbAbsMax: 64, codebookSize: 2048, refFrames: [2, 4], refTextMaxUnits: 12,
    });
  });
});

describe('qwen speech input (§3)', () => {
  for (const c of A.input_cases as { name: string; form: SpeechTextForm; input_hex: string; valid: boolean; reason?: string }[]) {
    it(c.name, () => {
      const r = parseSpeechTextOrderInput(fromHex(c.input_hex), c.form);
      if (c.valid) {
        expect(r.ok).toBe(true);
        if (r.ok) {
          // The canonical writer reproduces an input that reads back to the same members.
          const again = parseSpeechTextOrderInput(new TextEncoder().encode(speechTextOrderInputJson(r.input, c.form)), c.form);
          expect(again).toEqual(r);
        }
      } else {
        expect(r).toEqual({ ok: false, reason: c.reason });
      }
    });
  }
});

describe('qwen speech request (§4)', () => {
  for (const c of A.request_cases) {
    it(c.name, () => {
      if (!Object.values(ID).includes(c.registration_hash_hex)) {
        expect(() => speechTextRequestFor({ registryJson: REGISTRY, registrationHash: c.registration_hash_hex, taskType: c.task_type, workUnits: 0, taskId: c.task_id_hex, inputBytes: INPUT[c.input_case]! }))
          .toThrow(expect.objectContaining({ code: 'SDK_LOCAL_SPEECH_MODEL_NOT_REGISTERED' }));
        expect(c.reason).toBe('work_units_not_registered');
        return;
      }
      const r = speechTextRequestFor({
        registryJson: REGISTRY, registrationHash: c.registration_hash_hex, taskType: c.task_type, workUnits: c.max_output_tokens ?? 0,
        taskId: c.task_id_hex, inputBytes: INPUT[c.input_case]!,
      });
      if (c.request_json == null) {
        expect(r).toEqual({ ok: false, reason: c.reason });
        return;
      }
      expect(r.ok).toBe(true);
      if (!r.ok) return;
      expect(r.units).toBe(c.units);
      expect(canon(speechTextRequestJson(r.request))).toBe(canon(c.request_json));
      expect(speechTextRequestJson(r.request)).toBe(c.request_json);
    });
  }
  it('weights Han and digits 3, kana and Hangul 2', () => {
    for (const u of A.units_cases) expect(speechTextUnits(u.text), u.text).toBe(u.units);
  });
});

describe('qwen order parts', () => {
  it('picks the smallest open tier and refuses what the registry refuses', () => {
    const registered = speechModelForRegistration(REGISTRY, ID['q-custom']!);
    const parts = speechTextOrderParts({ registered, input: { text: 'Hello Bob', language: 'English', voice: 'Ryan', seed: 5n } });
    expect(parts.spec.workUnits).toBe(500);
    expect(new TextDecoder().decode(parts.payload)).toBe('{"language":"English","seed":"5","text":"Hello Bob","voice":"Ryan"}');
    expect(() => speechTextOrderParts({ registered, input: { text: 'Hi', language: 'English', voice: 'Nobody', seed: 1n } }))
      .toThrow(expect.objectContaining({ code: 'SDK_LOCAL_SPEECH_REQUEST_INVALID' }));
    expect(() => speechTextOrderParts({ registered, input: { text: 'Hi', language: 'English', voice: 'Ryan', instruct: '', seed: 1n } }))
      .toThrow(expect.objectContaining({ code: 'SDK_LOCAL_SPEECH_INPUT_INVALID' }));
  });
  it('signs a clone order with an encoded voice profile', () => {
    const registered = speechModelForRegistration(REGISTRY, ID['q-clone']!);
    const frame = (f: number) => Array.from({ length: 16 }, (_, c) => (f * 16 + c) % 2048);
    const voicePrompt = encodeVoicePrompt({ mode: 'icl', spkEmb: [0.5, -1.25, 3, -0.0078125], refCodes: [frame(0), frame(1), frame(2)], refText: '参考。' });
    const parts = speechTextOrderParts({ registered, input: { text: 'Hi again.', language: 'English', voicePrompt, seed: 9n } });
    expect(parts.form).toBe('qwen-clone');
    const back = parseSpeechTextOrderInput(parts.payload, 'qwen-clone');
    expect(back.ok && back.input.voicePrompt).toEqual(voicePrompt);
    const xv = speechTextOrderParts({ registered, input: { text: 'Hi', language: 'English', voicePrompt: encodeVoicePrompt({ mode: 'xvec', spkEmb: [1, 2, 3, 64] }), seed: 1n } });
    expect(xv.form).toBe('qwen-clone');
    expect(() => speechTextOrderParts({ registered, input: { text: 'Hi', language: 'English', voicePrompt: encodeVoicePrompt({ mode: 'xvec', spkEmb: [1, 2, 3, 65] }), seed: 1n } }))
      .toThrow(expect.objectContaining({ details: { reason: 'spk_emb_out_of_range' } }));
  });
});

describe('base64 and bf16 helpers', () => {
  it('round-trips and refuses non-canonical base64', () => {
    for (let n = 0; n < 9; n++) {
      const b = Uint8Array.from({ length: n }, (_, i) => (i * 97 + 13) & 255);
      expect(base64Encode(b)).toBe(Buffer.from(b).toString('base64'));
      expect(base64DecodeCanonical(base64Encode(b))).toEqual(b);
    }
    for (const bad of ['AAB=', 'AA', 'AA==\n', '_-__', 'AA=A', ' AAAA']) expect(base64DecodeCanonical(bad), bad).toBeUndefined();
  });
  it('rounds to bf16 to nearest even', () => {
    expect(bf16Bits(1)).toBe(0x3f80);
    expect(bf16Bits(16)).toBe(0x4180);
    expect(bf16Bits(-0.0078125)).toBe(0xbc00);
    expect(bf16Bits(1 + 2 ** -8)).toBe(0x3f80);
    expect(bf16Bits(1 + 3 * 2 ** -8)).toBe(0x3f82);
    expect(bf16Bits(NaN) & 0x7fff).toBeGreaterThan(0x7f80);
    const d = decodeVoicePrompt(encodeVoicePrompt({ mode: 'xvec', spkEmbBf16Bits: [0x3f80, 0xffff] }));
    expect(Array.from(d!.spkEmbBf16Bits)).toEqual([0x3f80, 0xffff]);
  });
});

describe('qwen delivered file (§5)', () => {
  type FileCase = {
    name: string; entry: string; max_units: number; sample_frames: number; accepted: boolean; file_hex: string;
    task_id_hex?: string; chunks?: number; leaf_count?: number; file_leaf_index?: number; file_sha256_hex?: string;
    file_leaf_hash_hex?: string; output_file_path_hex?: string[]; anchor_root_hex?: string;
  };
  const cases = A.file_cases as FileCase[];
  it('has accepted and refused cases', () => {
    expect(cases.some((c) => c.accepted)).toBe(true);
    expect(cases.some((c) => !c.accepted)).toBe(true);
  });
  for (const c of cases) {
    it(c.name, () => {
      const model = speechModelForRegistration(REGISTRY, ID[c.entry]!).model;
      const file = fromHex(c.file_hex);
      const frames = speechWavSampleFrames(file, model.channels, model.sampleRate);
      expect(frames).toBe(c.sample_frames);
      expect(speechFramesWithinCap(model, c.max_units, frames!)).toBe(c.accepted);
      // a text-form entry without a tier is never accepted (audit 2026-12-08 round 3 S3)
      expect(speechFramesWithinCap(model, undefined, frames!)).toBe(false);
      expect(checkSpeechDeliveredFile({ model, requestId: '11'.repeat(32), root: '00'.repeat(32), file, path: [] }).ok).toBe(false);
      if (!c.accepted) {
        // A file outside the tier's frames is refused even with a path that would rebuild some root.
        const r = checkSpeechDeliveredFile({ model, requestId: '11'.repeat(32), root: '00'.repeat(32), file, path: [], maxUnits: c.max_units });
        expect(r.ok).toBe(false);
        return;
      }
      const n = speechLeafCount(frames!, model.chunkSamples);
      expect(n).toBe(c.leaf_count);
      expect(n).toBe(c.chunks! + 2);
      expect(c.file_leaf_index).toBe(n - 1);
      expect(toHex(sha256(file))).toBe(c.file_sha256_hex);
      const leaf = speechFileLeafHash(c.task_id_hex!, sha256(file));
      expect(toHex(leaf)).toBe(c.file_leaf_hash_hex);
      const path = c.output_file_path_hex!.map(fromHex);
      const r = checkSpeechDeliveredFile({ model, requestId: c.task_id_hex!, root: c.anchor_root_hex!, file, path, maxUnits: c.max_units });
      expect(r).toEqual({ ok: true, sampleFrames: c.sample_frames, fileSha256: c.file_sha256_hex });
      const other = imgvidRootFromPath(leaf, n - 2, n, path);
      expect(other === undefined || toHex(other) !== c.anchor_root_hex).toBe(true);
      expect(checkSpeechDeliveredFile({ model, requestId: c.task_id_hex!, root: '00'.repeat(32), file, path, maxUnits: c.max_units }).ok).toBe(false);
    });
  }
});
