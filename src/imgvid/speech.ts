import { sha256 } from '../codec/hash';
import { TrueOpenError, dataError } from '../errors/errors';
import { diffusionGenerationParams } from '../order/task-order-input';
import type { GenerationParamsV1 } from '../order/task-order';
import { concatBytes, fromHex, toHex } from '../util/bytes';
import { imgvidModelId, imgvidRequestId } from './assemble';
import { imgvidRootFromPath } from './merkle';
import { JsonParser, NotJson } from './order-input';
import type { JStr, JValue } from './order-input';
import { isWellFormedUtf16 } from './request';
import type { DiffusionModelManifestV1 } from '../manifest/model-manifest';

/**
 * Speech generation (TrueOpen/wire docs/ANCHOR_SPEECH_GENERATION_V1.md): a text-to-speech profile
 * is a diffusion-class profile (runtime class DIFFUSION_STEP_SAMPLE_V1, anchor commitment schema
 * version 3) whose registry entry has `kind: "speech"`. The order input carries phonemes, a voice
 * and a seed; W names an input length tier of the entry; the delivered file is a canonical WAV.
 */

/** shared.v1.TaskType of a speech order. */
export const SPEECH_TASK_TYPE = 8;

/** One input length tier of a speech entry. */
export interface SpeechSpec {
  /** The longest input of the tier, in units (Unicode code points of `phonemes`). */
  readonly maxUnits: number;
  readonly batchCap: number;
  /** W; absent on a tier that is registered but not open. */
  readonly workUnits?: number;
  /** Text forms: the most model frames a delivered WAV of this tier holds (§5). */
  readonly maxFrames?: number;
}

/** The input forms of a speech entry (§2): phonemes, or a Qwen3-TTS text form. */
export type SpeechInputForm = 'phonemes' | 'qwen-custom' | 'qwen-design' | 'qwen-clone';

/** The voice profile shape and bounds a qwen-clone entry registers. A reference frame is 16 codes. */
export interface SpeechVoiceProfileLimits {
  /** Values of the speaker embedding (bf16 each). */
  readonly spkEmbDim: number;
  /** Every embedding value has |x| at most this. */
  readonly spkEmbAbsMax: number;
  /** Every reference code is below this. */
  readonly codebookSize: number;
  /** [min, max] reference frames, inclusive. */
  readonly refFrames: readonly [number, number];
  /** The longest reference transcript, in weighted units. */
  readonly refTextMaxUnits: number;
}

/** A speech entry of the registry, as far as a client needs it (§2). */
export interface SpeechModel {
  readonly kind: 'speech';
  readonly input: SpeechInputForm;
  readonly sampleRate: number;
  readonly channels: number;
  /** Sample frames one PCM chunk leaf commits to. */
  readonly chunkSamples: number;
  /** The voices an order may name: phonemes and qwen-custom; empty for the other forms. */
  readonly voices: readonly string[];
  /** The code points an order's phonemes may contain; empty for a text form. */
  readonly alphabet: string;
  readonly specs: readonly SpeechSpec[];
  /** Text forms: the languages an order may name. */
  readonly languages?: readonly string[];
  /** qwen-custom and qwen-design: the longest instruct, in weighted units. */
  readonly instructMax?: number;
  /** qwen-clone: the voice profile's shape and bounds. */
  readonly voiceProfile?: SpeechVoiceProfileLimits;
  /** Text forms: the sample frames one model frame decodes to (§2); a delivered WAV holds whole frames. */
  readonly samplesPerFrame?: number;
}

/** The speech entry a profile's registration_hash pins, with its model id recomputed. */
export interface SpeechRegisteredModel {
  readonly envClassId: string;
  readonly name: string;
  readonly model: SpeechModel;
  /** 64 lowercase hex: equals the registration_hash. */
  readonly modelId: string;
}

/** What a speech order's input carries (§3). */
export interface SpeechOrderInput {
  readonly phonemes: string;
  readonly voice: string;
  /** In [0, 2^63). */
  readonly seed: bigint;
}

/** The input rules of §3, in the order a reader applies them. */
export type SpeechOrderInputRejection =
  | 'invalid_utf8'
  | 'not_json'
  | 'not_object'
  | 'duplicate_key'
  | 'unknown_key'
  | 'missing_key'
  | 'wrong_type'
  | 'phonemes_empty'
  | 'voice_empty'
  | 'seed_format'
  | 'seed_range';

/** Why a task has no checker request (§4), in the order the rules apply. */
export type SpeechRequestRefusal =
  | 'work_units_not_registered'
  | 'spec_does_not_match_task_type'
  | 'voice_not_registered'
  | 'phoneme_not_in_alphabet'
  | 'length_not_in_spec';

/** The full checker request of a speech order (§4). */
export interface SpeechRequest {
  readonly requestId: string;
  readonly model: string;
  readonly maxUnits: number;
  readonly phonemes: string;
  readonly voice: string;
  readonly seed: bigint;
}

const SEED_LIMIT = 1n << 63n;
const KEYS = ['phonemes', 'voice', 'seed'] as const;

const registryInvalid = (why: string): TrueOpenError => new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SPEECH_REGISTRY_INVALID', `speech registry: ${why}`);

function positiveInt(o: Record<string, unknown>, key: string, where: string): number {
  const v = o[key];
  if (typeof v !== 'number' || !Number.isSafeInteger(v) || v < 1) throw registryInvalid(`${where}.${key} is not a positive integer`);
  return v;
}

/** The number of Unicode code points of a string: the length of a phoneme input in units (§2). */
export function speechUnits(phonemes: string): number {
  let n = 0;
  for (const _ of phonemes) n++;
  return n;
}

/** Reads a registry entry of `kind: "speech"` (§2). Throws SDK_LOCAL_SPEECH_REGISTRY_INVALID for a malformed one. */
export function speechModelFromEntry(name: string, entry: unknown): SpeechModel {
  if (typeof entry !== 'object' || entry === null) throw registryInvalid(`models.${name} is not an object`);
  const m = entry as Record<string, unknown>;
  if (m['kind'] !== 'speech') throw registryInvalid(`models.${name}.kind is not speech`);
  const sp = m['speech'];
  if (typeof sp !== 'object' || sp === null) throw registryInvalid(`models.${name}.speech is not an object`);
  const s = sp as Record<string, unknown>;
  const where = `models.${name}.speech`;
  const form = s['input'];
  if (form !== 'phonemes' && form !== 'qwen-custom' && form !== 'qwen-design' && form !== 'qwen-clone') {
    throw registryInvalid(`${where}.input ${JSON.stringify(form)} is not phonemes, qwen-custom, qwen-design or qwen-clone`);
  }
  const strList = (key: string, required: boolean): string[] => {
    const v = s[key];
    if (v === undefined || v === null) {
      if (required) throw registryInvalid(`${where}.${key} is not a non-empty list of distinct non-empty strings`);
      return [];
    }
    if (!Array.isArray(v) || (required && v.length === 0) || !v.every((x) => typeof x === 'string' && x !== '' && isWellFormedUtf16(x)) || new Set(v).size !== v.length) {
      throw registryInvalid(`${where}.${key} is not a non-empty list of distinct non-empty strings`);
    }
    return v as string[];
  };
  const voices = strList('voices', form === 'phonemes' || form === 'qwen-custom');
  if ((form === 'qwen-design' || form === 'qwen-clone') && voices.length !== 0) throw registryInvalid(`${where}.voices is registered for input ${form}`);
  const alphabet = form === 'phonemes' ? s['alphabet'] : (s['alphabet'] ?? '');
  if (typeof alphabet !== 'string' || (form === 'phonemes' && (alphabet === '' || !isWellFormedUtf16(alphabet)))) throw registryInvalid(`${where}.alphabet is not a non-empty string`);
  if (form !== 'phonemes' && alphabet !== '') throw registryInvalid(`${where}.alphabet is registered for input ${form}`);
  const extra: { languages?: readonly string[]; instructMax?: number; voiceProfile?: SpeechVoiceProfileLimits; samplesPerFrame?: number } = {};
  if (form !== 'phonemes') {
    if (s['units'] !== 'weighted-v1') throw registryInvalid(`${where}.units ${JSON.stringify(s['units'])} is not weighted-v1`);
    extra.languages = strList('languages', true);
    if (form === 'qwen-clone') {
      const rf = s['ref_frames'];
      if (!Array.isArray(rf) || rf.length !== 2 || !rf.every((x) => typeof x === 'number' && Number.isSafeInteger(x) && x >= 1) || rf[0] > rf[1]) {
        throw registryInvalid(`${where}.ref_frames is not [min, max] with 0 < min <= max`);
      }
      extra.voiceProfile = {
        spkEmbDim: positiveInt(s, 'spk_emb_dim', where), spkEmbAbsMax: positiveInt(s, 'spk_emb_abs_max', where),
        codebookSize: positiveInt(s, 'codebook_size', where), refFrames: [rf[0] as number, rf[1] as number],
        refTextMaxUnits: positiveInt(s, 'ref_text_max_units', where),
      };
    } else {
      extra.instructMax = positiveInt(s, 'instruct_max_units', where);
    }
  }
  const specsRaw = m['specs'];
  if (!Array.isArray(specsRaw) || specsRaw.length === 0) throw registryInvalid(`models.${name}.specs is not a non-empty list`);
  const seenUnits = new Set<number>();
  const seenW = new Set<number>();
  const specs = specsRaw.map((sr, i): SpeechSpec => {
    const at = `models.${name}.specs[${i}]`;
    if (typeof sr !== 'object' || sr === null) throw registryInvalid(`${at} is not an object`);
    const o = sr as Record<string, unknown>;
    const maxUnits = positiveInt(o, 'max_units', at);
    if (seenUnits.has(maxUnits)) throw registryInvalid(`${at}.max_units ${maxUnits} appears twice`);
    seenUnits.add(maxUnits);
    // A text-form tier registers its frame cap (§2).
    const cap = form !== 'phonemes' ? { maxFrames: positiveInt(o, 'max_frames', at) } : {};
    const w = o['work_units'];
    if (w !== undefined && w !== null) {
      const workUnits = positiveInt(o, 'work_units', at);
      if (seenW.has(workUnits)) throw registryInvalid(`${at}.work_units ${workUnits} appears twice`);
      seenW.add(workUnits);
      return { maxUnits, batchCap: positiveInt(o, 'batch_cap', at), workUnits, ...cap };
    }
    return { maxUnits, batchCap: positiveInt(o, 'batch_cap', at), ...cap };
  });
  if (form !== 'phonemes') (extra as { samplesPerFrame?: number }).samplesPerFrame = positiveInt(m, 'samples_per_frame', `models.${name}`);
  return {
    kind: 'speech',
    input: form,
    sampleRate: positiveInt(s, 'sample_rate', where),
    channels: positiveInt(s, 'channels', where),
    chunkSamples: positiveInt(s, 'chunk_samples', where),
    voices,
    alphabet,
    specs,
    ...extra,
  };
}

function hex64(field: string, v: string): string {
  const h = (v.startsWith('0x') ? v.slice(2) : v).toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(h)) throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SPEECH_REQUEST_INVALID', `${field} is not 32 bytes of hex: ${JSON.stringify(v)}`);
  return h;
}

/** The raw entry of a registry (format ivc-registry-1) whose recomputed model id is `registrationHash`. */
export function entryForRegistration(registryJson: unknown, registrationHash: string): { envClassId: string; name: string; entry: Record<string, unknown>; modelId: string } {
  if (typeof registryJson !== 'object' || registryJson === null) throw registryInvalid('not an object');
  const r = registryJson as Record<string, unknown>;
  if (r['format'] !== 'ivc-registry-1') throw registryInvalid(`format ${JSON.stringify(r['format'])} is not ivc-registry-1`);
  const envClassId = r['env_class_id'];
  if (typeof envClassId !== 'string' || !/^[0-9a-f]{64}$/.test(envClassId)) throw registryInvalid('env_class_id is not 64 lowercase hex');
  const models = r['models'];
  if (typeof models !== 'object' || models === null) throw registryInvalid('models is not an object');
  const want = hex64('registration_hash', registrationHash);
  const entries = models as Record<string, unknown>;
  const hits = Object.keys(entries).filter((name) => imgvidModelId(envClassId, entries[name]) === want);
  if (hits.length !== 1) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SPEECH_MODEL_NOT_REGISTERED',
      hits.length === 0 ? `no entry of the registry hashes to registration_hash ${want}` : `several entries hash to registration_hash ${want}`);
  }
  const name = hits[0]!;
  const entry = entries[name];
  if (typeof entry !== 'object' || entry === null) throw registryInvalid(`models.${name} is not an object`);
  return { envClassId, name, entry: entry as Record<string, unknown>, modelId: want };
}

/** One 30-second audio chunk tier of a SPEECH_TRANSCRIBE_V1 entry. */
export interface TranscribeSpec {
  /** Maximum 30-second audio chunks accepted by this tier. */
  readonly maxChunks: number;
  readonly batchCap: number;
  /** W; absent on a tier that is registered but not open. */
  readonly workUnits?: number;
}

/** A deterministic ASR (`speech-transcribe-v1`, `SPEECH_TRANSCRIBE_V1`) entry of the registry. */
export interface TranscribeModel {
  readonly kind: 'speech';
  readonly input: 'speech-transcribe-v1';
  readonly sampleRate: number;
  readonly channels: number;
  readonly chunkSamples: number;
  readonly languages: readonly string[];
  readonly tasks: readonly ('transcribe' | 'translate')[];
  readonly chunkSeconds: number;
  readonly temperatureMilli: number;
  readonly specs: readonly TranscribeSpec[];
}

/** The transcribe entry a profile's registration_hash pins, with its model id recomputed. */
export interface TranscribeRegisteredModel {
  readonly envClassId: string;
  readonly name: string;
  readonly model: TranscribeModel;
  /** 64 lowercase hex: equals the registration_hash. */
  readonly modelId: string;
}

/** Reads a deterministic ASR registry entry (`kind: "speech"`, `speech.input: "speech-transcribe-v1"`). */
export function transcribeModelFromEntry(name: string, entry: unknown): TranscribeModel {
  if (typeof entry !== 'object' || entry === null) throw registryInvalid(`models.${name} is not an object`);
  const m = entry as Record<string, unknown>;
  if (m['kind'] !== 'speech') throw registryInvalid(`models.${name}.kind is not speech`);
  const sp = m['speech'];
  if (typeof sp !== 'object' || sp === null) throw registryInvalid(`models.${name}.speech is not an object`);
  const s = sp as Record<string, unknown>;
  const where = `models.${name}.speech`;
  if (s['input'] !== 'speech-transcribe-v1') {
    throw registryInvalid(`${where}.input ${JSON.stringify(s['input'])} is not speech-transcribe-v1`);
  }
  const trRaw = m['transcribe'];
  const tr = (typeof trRaw === 'object' && trRaw !== null ? trRaw : {}) as Record<string, unknown>;
  const whereTr = `models.${name}.transcribe`;
  const rawLangs = tr['languages'] ?? s['languages'];
  const languages = Array.isArray(rawLangs) && rawLangs.every((x) => typeof x === 'string' && x !== '') ? (rawLangs as string[]) : [];
  const rawTasks = tr['tasks'] ?? ['transcribe', 'translate'];
  if (!Array.isArray(rawTasks) || rawTasks.length === 0 || !rawTasks.every((t) => t === 'transcribe' || t === 'translate')) {
    throw registryInvalid(`${whereTr}.tasks is not a non-empty list of transcribe / translate`);
  }
  const chunkSeconds = tr['chunk_seconds'] !== undefined ? positiveInt(tr, 'chunk_seconds', whereTr) : 30;
  const tempRaw = tr['temperature_milli'] ?? 0;
  if (typeof tempRaw !== 'number' || !Number.isSafeInteger(tempRaw) || tempRaw !== 0) {
    throw registryInvalid(`${whereTr}.temperature_milli must be 0`);
  }
  const specsRaw = m['specs'];
  if (!Array.isArray(specsRaw) || specsRaw.length === 0) throw registryInvalid(`models.${name}.specs is not a non-empty list`);
  const seenChunks = new Set<number>();
  const seenW = new Set<number>();
  const specs = specsRaw.map((sr, i): TranscribeSpec => {
    const at = `models.${name}.specs[${i}]`;
    if (typeof sr !== 'object' || sr === null) throw registryInvalid(`${at} is not an object`);
    const o = sr as Record<string, unknown>;
    const maxChunks = o['max_chunks'] !== undefined ? positiveInt(o, 'max_chunks', at) : positiveInt(o, 'max_units', at);
    if (seenChunks.has(maxChunks)) throw registryInvalid(`${at}.max_chunks ${maxChunks} appears twice`);
    seenChunks.add(maxChunks);
    const batchCap = o['batch_cap'] !== undefined ? positiveInt(o, 'batch_cap', at) : 1;
    const w = o['work_units'];
    if (w !== undefined && w !== null) {
      const workUnits = positiveInt(o, 'work_units', at);
      if (seenW.has(workUnits)) throw registryInvalid(`${at}.work_units ${workUnits} appears twice`);
      seenW.add(workUnits);
      return { maxChunks, batchCap, workUnits };
    }
    return { maxChunks, batchCap };
  });
  return {
    kind: 'speech',
    input: 'speech-transcribe-v1',
    sampleRate: s['sample_rate'] !== undefined ? positiveInt(s, 'sample_rate', where) : 16000,
    channels: s['channels'] !== undefined ? positiveInt(s, 'channels', where) : 1,
    chunkSamples: s['chunk_samples'] !== undefined ? positiveInt(s, 'chunk_samples', where) : 480000,
    languages,
    tasks: rawTasks as ('transcribe' | 'translate')[],
    chunkSeconds,
    temperatureMilli: 0,
    specs,
  };
}

/**
 * The SPEECH_TRANSCRIBE_V1 entry of the registry whose model id equals `registrationHash`
 * (recomputed from the entry, never read from `model_ids`).
 */
export function transcribeModelForRegistration(registryJson: unknown, registrationHash: string): TranscribeRegisteredModel {
  const hit = entryForRegistration(registryJson, registrationHash);
  if (hit.entry['kind'] !== 'speech') {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SPEECH_MODEL_NOT_REGISTERED',
      `registry entry ${hit.name} of registration_hash ${hit.modelId} has kind ${JSON.stringify(hit.entry['kind'])}, not speech`);
  }
  return { envClassId: hit.envClassId, name: hit.name, model: transcribeModelFromEntry(hit.name, hit.entry), modelId: hit.modelId };
}

/**
 * The speech entry of the registry whose model id equals `registrationHash` (recomputed from the
 * entry, never read from `model_ids`). An entry of another kind is
 * SDK_LOCAL_SPEECH_MODEL_NOT_REGISTERED.
 */
export function speechModelForRegistration(registryJson: unknown, registrationHash: string): SpeechRegisteredModel {
  const hit = entryForRegistration(registryJson, registrationHash);
  if (hit.entry['kind'] !== 'speech') {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SPEECH_MODEL_NOT_REGISTERED',
      `registry entry ${hit.name} of registration_hash ${hit.modelId} has kind ${JSON.stringify(hit.entry['kind'])}, not speech`);
  }
  return { envClassId: hit.envClassId, name: hit.name, model: speechModelFromEntry(hit.name, hit.entry), modelId: hit.modelId };
}

const utf8Strict = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

/**
 * Reads a speech order input as the contract does (§3): the three members, or the first rule the
 * bytes break. Whitespace, member order and string escapes are free. The rules that need the
 * registry (voice, alphabet, length) belong to the request (speechRequestFor).
 */
export function parseSpeechOrderInput(bytes: Uint8Array):
  | { readonly ok: true; readonly input: SpeechOrderInput }
  | { readonly ok: false; readonly reason: SpeechOrderInputRejection } {
  const no = (reason: SpeechOrderInputRejection) => ({ ok: false, reason }) as const;
  let text: string;
  try {
    text = utf8Strict.decode(bytes);
  } catch {
    return no('invalid_utf8');
  }
  const p = new JsonParser(text);
  let v: JValue;
  try {
    v = p.value();
    p.space();
    if (p.pos !== text.length) throw new NotJson();
  } catch (e) {
    if (e instanceof NotJson) return no('not_json');
    throw e;
  }
  if (v.kind !== 'object') return no('not_object');
  const members = new Map<string, JValue>();
  for (const [name, value] of v.members) {
    if (members.has(name)) return no('duplicate_key');
    members.set(name, value);
  }
  for (const name of members.keys()) if (!(KEYS as readonly string[]).includes(name)) return no('unknown_key');
  for (const k of KEYS) if (!members.has(k)) return no('missing_key');
  const strs = KEYS.map((k) => members.get(k)!);
  if (strs.some((s) => s.kind !== 'string')) return no('wrong_type');
  const [phonemes, voice, seed] = strs as JStr[];
  if (!phonemes!.wellFormed || !voice!.wellFormed || !seed!.wellFormed) return no('invalid_utf8');
  if (phonemes!.text === '') return no('phonemes_empty');
  if (voice!.text === '') return no('voice_empty');
  if (!/^(?:0|[1-9][0-9]*)$/.test(seed!.text)) return no('seed_format');
  const seedValue = BigInt(seed!.text);
  if (seedValue >= SEED_LIMIT) return no('seed_range');
  return { ok: true, input: { phonemes: phonemes!.text, voice: voice!.text, seed: seedValue } };
}

function inputRejection(i: SpeechOrderInput): SpeechOrderInputRejection | undefined {
  if (typeof i.phonemes !== 'string' || typeof i.voice !== 'string' || typeof i.seed !== 'bigint') return 'wrong_type';
  if (!isWellFormedUtf16(i.phonemes) || !isWellFormedUtf16(i.voice)) return 'invalid_utf8';
  if (i.phonemes === '') return 'phonemes_empty';
  if (i.voice === '') return 'voice_empty';
  if (i.seed < 0n || i.seed >= SEED_LIMIT) return 'seed_range';
  return undefined;
}

/**
 * The order input's bytes for a complete input: compact JSON, members in sorted order, seed as a
 * decimal string. Throws SDK_LOCAL_SPEECH_INPUT_INVALID (`details.reason`) for an input a reader
 * would refuse. Draw the seed once, before signing, and keep these bytes: input_hash is their
 * SHA-256.
 */
export function speechOrderInputJson(input: SpeechOrderInput): string {
  const reason = inputRejection(input);
  if (reason !== undefined) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SPEECH_INPUT_INVALID', `speech order input: ${reason}`, { details: { reason } });
  }
  return `{"phonemes":${JSON.stringify(input.phonemes)},"seed":"${input.seed}","voice":${JSON.stringify(input.voice)}}`;
}

/** The first refusal of §4 rules 3 to 5 for an input against a speech entry and one of its open specs. */
export function speechInputRefusal(model: SpeechModel, spec: SpeechSpec, input: Pick<SpeechOrderInput, 'phonemes' | 'voice'>): SpeechRequestRefusal | undefined {
  if (!model.voices.includes(input.voice)) return 'voice_not_registered';
  const alphabet = new Set(model.alphabet);
  let units = 0;
  for (const cp of input.phonemes) {
    if (!alphabet.has(cp)) return 'phoneme_not_in_alphabet';
    units++;
  }
  if (units > spec.maxUnits) return 'length_not_in_spec';
  if (model.specs.some((o) => o.workUnits !== undefined && o.maxUnits < spec.maxUnits && o.maxUnits >= units)) return 'length_not_in_spec';
  return undefined;
}

/**
 * The spec an order for these phonemes must name: the open spec with the smallest max_units that
 * is at least the input's length. Undefined when the input is longer than every open spec.
 */
export function speechSpecForPhonemes(model: SpeechModel, phonemes: string): SpeechSpec | undefined {
  const units = speechUnits(phonemes);
  let best: SpeechSpec | undefined;
  for (const s of model.specs) {
    if (s.workUnits === undefined || s.maxUnits < units) continue;
    if (best === undefined || s.maxUnits < best.maxUnits) best = s;
  }
  return best;
}

export function taskTypeNumber(t: number | string): number | undefined {
  if (typeof t === 'number') return t;
  const names: Record<string, number> = { IMAGE_GENERATION: 5, VIDEO_GENERATION: 7, SPEECH_GENERATION: SPEECH_TASK_TYPE };
  return names[t.startsWith('TASK_TYPE_') ? t.slice('TASK_TYPE_'.length) : t];
}

/**
 * The full checker request of a task (§4), or the first reason it has none. Built by the same rule
 * by the SDK, the Builders, the Worker and every panel member: the entry whose model id is
 * `registrationHash`, the open spec whose W is the order's max_output_tokens, the task id and the
 * input (as parseSpeechOrderInput reads it). `taskType` is the order's (number or name), so an
 * image or video order on a speech entry, and a speech order on another entry, are refused too.
 */
export function speechRequestFor(p: {
  readonly registryJson: unknown;
  readonly registrationHash: string;
  readonly taskType: number | string;
  readonly workUnits: number | bigint;
  readonly taskId: string;
  readonly input: SpeechOrderInput;
}): { readonly ok: true; readonly request: SpeechRequest; readonly spec: SpeechSpec; readonly model: SpeechRegisteredModel; readonly units: number }
  | { readonly ok: false; readonly reason: SpeechRequestRefusal } {
  const hit = entryForRegistration(p.registryJson, p.registrationHash);
  const w = BigInt(p.workUnits);
  const rawSpecs = Array.isArray(hit.entry['specs']) ? (hit.entry['specs'] as unknown[]) : [];
  const open = rawSpecs.some((s) => {
    const wu = typeof s === 'object' && s !== null ? (s as Record<string, unknown>)['work_units'] : undefined;
    return typeof wu === 'number' && Number.isSafeInteger(wu) && wu > 0 && BigInt(wu) === w;
  });
  if (!open) return { ok: false, reason: 'work_units_not_registered' };
  const speechEntry = hit.entry['kind'] === 'speech';
  if (speechEntry !== (taskTypeNumber(p.taskType) === SPEECH_TASK_TYPE)) return { ok: false, reason: 'spec_does_not_match_task_type' };
  const model = speechModelFromEntry(hit.name, hit.entry);
  const spec = model.specs.find((s) => s.workUnits !== undefined && BigInt(s.workUnits) === w)!;
  const reason = speechInputRefusal(model, spec, p.input);
  if (reason !== undefined) return { ok: false, reason };
  return {
    ok: true,
    request: { requestId: imgvidRequestId(p.taskId), model: hit.name, maxUnits: spec.maxUnits, phonemes: p.input.phonemes, voice: p.input.voice, seed: p.input.seed },
    spec,
    model: { envClassId: hit.envClassId, name: hit.name, model, modelId: hit.modelId },
    units: speechUnits(p.input.phonemes),
  };
}

/** speechRequestFor, throwing SDK_LOCAL_SPEECH_INPUT_INVALID or SDK_LOCAL_SPEECH_REQUEST_INVALID (`details.reason`). */
export function assembleSpeechRequest(p: Parameters<typeof speechRequestFor>[0]): { readonly request: SpeechRequest; readonly spec: SpeechSpec; readonly model: SpeechRegisteredModel } {
  speechOrderInputJson(p.input); // the input rules
  const r = speechRequestFor(p);
  if (!r.ok) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SPEECH_REQUEST_INVALID', `speech request: ${r.reason}`, { details: { reason: r.reason } });
  }
  return { request: r.request, spec: r.spec, model: r.model };
}

/**
 * The request as JSON for the checker: snake_case keys in sorted order, seed as a JSON integer
 * written exactly. The request is never hashed, so its form is free; this writes checker canonical
 * JSON, as the wire vectors do.
 */
export function speechRequestJson(req: SpeechRequest): string {
  return `{"max_units":${req.maxUnits},"model":${JSON.stringify(req.model)},"phonemes":${JSON.stringify(req.phonemes)},"request_id":${JSON.stringify(req.requestId)},"seed":${req.seed},"voice":${JSON.stringify(req.voice)}}`;
}

/** The speech fields of an order, to be spread into `TaskOrderIntent` and `OpenTaskParams`. */
export interface SpeechOrderParts {
  readonly taskType: typeof SPEECH_TASK_TYPE;
  /** The order input's exact bytes; input_hash is their SHA-256. */
  readonly payload: Uint8Array;
  /** max_output_tokens = W, max_output_duration = W x 10 ms, the fixed decoding params. */
  readonly generationParams: GenerationParamsV1;
  readonly inputMediaType: 'application/json';
  /** The tier the order names. */
  readonly spec: SpeechSpec;
  /** The input's length in units. */
  readonly units: number;
  /** The input as written, its seed included: keep it to re-sign the same order. */
  readonly input: SpeechOrderInput;
}

/**
 * The speech fields of an order for a registered speech entry: the smallest open spec that fits
 * the phonemes (or, with `workUnits`, that spec checked against the same rule), the input bytes
 * and the generation params. SDK_LOCAL_SPEECH_INPUT_INVALID for an input a reader would refuse,
 * SDK_LOCAL_SPEECH_REQUEST_INVALID (`details.reason`, a §4 refusal) for one the registry refuses.
 */
export function speechOrderParts(p: {
  readonly registered: SpeechRegisteredModel;
  readonly input: SpeechOrderInput;
  readonly workUnits?: number | bigint;
}): SpeechOrderParts {
  const json = speechOrderInputJson(p.input);
  const model = p.registered.model;
  const refuse = (reason: SpeechRequestRefusal): TrueOpenError =>
    new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SPEECH_REQUEST_INVALID', `speech request: ${reason}`, { details: { reason } });
  let spec: SpeechSpec | undefined;
  if (p.workUnits !== undefined) {
    const w = BigInt(p.workUnits);
    spec = model.specs.find((s) => s.workUnits !== undefined && BigInt(s.workUnits) === w);
    if (spec === undefined) throw refuse('work_units_not_registered');
  } else {
    // The voice and alphabet rules come before the length rule, whatever tier is tried.
    spec = speechSpecForPhonemes(model, p.input.phonemes) ?? model.specs.filter((s) => s.workUnits !== undefined).sort((a, b) => b.maxUnits - a.maxUnits)[0];
    if (spec === undefined) throw refuse('work_units_not_registered');
  }
  const reason = speechInputRefusal(model, spec, p.input);
  if (reason !== undefined) throw refuse(reason);
  return {
    taskType: SPEECH_TASK_TYPE,
    payload: new TextEncoder().encode(json),
    generationParams: diffusionGenerationParams(BigInt(spec.workUnits!)),
    inputMediaType: 'application/json',
    spec,
    units: speechUnits(p.input.phonemes),
    input: p.input,
  };
}

/** A speech profile's registration, as TrueOpenClient.speechRegistration reads it. */
export interface SpeechRegistration {
  /** The verified DiffusionModelProfileManifestV1. */
  readonly manifest: DiffusionModelManifestV1;
  /** The profile's task types on chain, without prefix. */
  readonly taskTypes: readonly string[];
  /** The speech entry the profile pins (its model id is the registration_hash). */
  readonly registered: SpeechRegisteredModel;
  readonly registryJson: unknown;
  /** The entry's open tiers, by ascending max_units. */
  readonly openSpecs: readonly SpeechSpec[];
}

const ascii = (s: string): Uint8Array => new TextEncoder().encode(s);
function u32le(n: number): Uint8Array {
  return new Uint8Array([n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff, (n >>> 24) & 0xff]);
}
function u16le(n: number): Uint8Array {
  return new Uint8Array([n & 0xff, (n >>> 8) & 0xff]);
}
function u32be(n: number): Uint8Array {
  return new Uint8Array([(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]);
}

/** The 44-byte header of the canonical WAV of §5 for `dataBytes` bytes of 16-bit PCM. */
export function speechWavHeader(channels: number, sampleRate: number, dataBytes: number): Uint8Array {
  return concatBytes(
    ascii('RIFF'), u32le(36 + dataBytes), ascii('WAVE'),
    ascii('fmt '), u32le(16), u16le(1), u16le(channels), u32le(sampleRate), u32le(sampleRate * channels * 2), u16le(channels * 2), u16le(16),
    ascii('data'), u32le(dataBytes),
  );
}

/**
 * The number of sample frames of a file that is the canonical WAV of §5 for the entry's channels
 * and sample rate, or undefined when it is not: shorter than 45 bytes, a data length that is not a
 * positive multiple of the frame size or is above 2^32 - 37, or any other first 44 bytes.
 */
export function speechWavSampleFrames(file: Uint8Array, channels: number, sampleRate: number): number | undefined {
  if (file.length < 45) return undefined;
  const d = file.length - 44;
  if (d % (channels * 2) !== 0 || d > 0xffff_ffff - 36) return undefined;
  const header = speechWavHeader(channels, sampleRate, d);
  for (let i = 0; i < 44; i++) if (file[i] !== header[i]) return undefined;
  return d / (channels * 2);
}

/** file_leaf of §5: SHA-256(0x00 || "AUD1" || 0x04 || u32_be(len(request_id)) || request_id || u32_be(0) || SHA-256(file)). */
export function speechFileLeafHash(requestId: string, fileSha256: Uint8Array): Uint8Array {
  if (!isWellFormedUtf16(requestId)) throw new RangeError('request_id is not well-formed Unicode');
  const rid = new TextEncoder().encode(requestId);
  return sha256(concatBytes(new Uint8Array([0x00, 0x41, 0x55, 0x44, 0x31, 0x04]), u32be(rid.length), rid, u32be(0), fileSha256));
}

/** Leaves of a speech order's tree: ceil(sampleFrames / chunkSamples) + 2; the file leaf is the last. */
export function speechLeafCount(sampleFrames: number, chunkSamples: number): number {
  return Math.ceil(sampleFrames / chunkSamples) + 2;
}

/**
 * Whether `file` is the canonical WAV the task's anchor root commits to (§5): the WAV check for
 * the entry's channels and sample rate, then the file leaf's audit path in the tree sized by the
 * file's sample count. `root` is the 32-byte anchor root, as bytes or hex (with or without 0x);
 * `path` the sibling hashes, bottom-up, as bytes or 64-hex strings.
 */
export function checkSpeechDeliveredFile(p: {
  readonly model: Pick<SpeechModel, 'channels' | 'sampleRate' | 'chunkSamples' | 'input'> & Partial<Pick<SpeechModel, 'specs' | 'samplesPerFrame'>>;
  readonly requestId: string;
  readonly root: string | Uint8Array;
  readonly file: Uint8Array;
  readonly path: readonly (string | Uint8Array)[];
  /**
   * The order's tier (its request's max_units). Required for a text-form model: the WAV must be whole
   * frames within the tier's frame cap (§5), and a text-form file without a tier is refused.
   */
  readonly maxUnits?: number;
}): { readonly ok: boolean; readonly sampleFrames?: number; readonly fileSha256?: string } {
  const frames = speechWavSampleFrames(p.file, p.model.channels, p.model.sampleRate);
  if (frames === undefined) return { ok: false };
  if (!speechFramesWithinCap(p.model, p.maxUnits, frames)) return { ok: false };
  const n = speechLeafCount(frames, p.model.chunkSamples);
  const fileSha = sha256(p.file);
  const r = imgvidRootFromPath(speechFileLeafHash(p.requestId, fileSha), n - 1, n, p.path.map((x) => (typeof x === 'string' ? fromHex(x) : x)));
  const want = typeof p.root === 'string' ? (p.root.startsWith('0x') ? p.root.slice(2) : p.root).toLowerCase() : toHex(p.root);
  if (r === undefined || toHex(r) !== want) return { ok: false };
  return { ok: true, sampleFrames: frames, fileSha256: toHex(fileSha) };
}

/**
 * §5 item 2: a delivered WAV of a text-form entry holds whole model frames (samples_per_frame) and at most the
 * tier's max_frames. A phonemes entry has no cap to check. A text-form entry without a tier (maxUnits
 * undefined) is refused: the cap cannot be checked, so the file is not accepted.
 */
export function speechFramesWithinCap(
  model: Pick<SpeechModel, 'input'> & Partial<Pick<SpeechModel, 'specs' | 'samplesPerFrame'>>, maxUnits: number | undefined, sampleFrames: number,
): boolean {
  if (model.input === 'phonemes') return true;
  if (maxUnits === undefined) return false;
  const spec = model.specs?.find((s) => s.maxUnits === maxUnits);
  const spf = model.samplesPerFrame;
  if (spec === undefined || spec.maxFrames === undefined || spf === undefined) return false;
  return sampleFrames % spf === 0 && sampleFrames / spf <= spec.maxFrames;
}

/** checkSpeechDeliveredFile, throwing DATA_SPEECH_FILE_MISMATCH when the file is not the committed one. */
export function verifySpeechDeliveredFile(p: Parameters<typeof checkSpeechDeliveredFile>[0]): { readonly sampleFrames: number; readonly fileSha256: string } {
  const r = checkSpeechDeliveredFile(p);
  if (!r.ok) throw dataError('DATA_SPEECH_FILE_MISMATCH', `the delivered file of ${JSON.stringify(p.requestId)} is not the canonical WAV its root on chain commits to`);
  return { sampleFrames: r.sampleFrames!, fileSha256: r.fileSha256! };
}
