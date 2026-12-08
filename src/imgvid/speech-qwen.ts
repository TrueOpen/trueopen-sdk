import { TrueOpenError } from '../errors/errors';
import { diffusionGenerationParams } from '../order/task-order-input';
import { imgvidRequestId } from './assemble';
import { JsonParser, NotJson } from './order-input';
import type { JObj, JStr, JValue } from './order-input';
import { isWellFormedUtf16 } from './request';
import { SPEECH_TASK_TYPE, entryForRegistration, speechModelFromEntry, taskTypeNumber } from './speech';
import type { SpeechModel, SpeechOrderParts, SpeechRegisteredModel, SpeechSpec } from './speech';

/**
 * The Qwen3-TTS text input forms of a speech entry (TrueOpen/wire docs/ANCHOR_SPEECH_GENERATION_V1.md
 * §2–4): `qwen-custom` (CustomVoice: text, language, a registered voice and an optional instruct),
 * `qwen-design` (VoiceDesign: text, language and a required voice description in `instruct`) and
 * `qwen-clone` (Base: text, language and a voice profile computed before signing). The voice profile
 * is part of the signed input; the SDK does not compute it (no encoder here): it comes from the
 * platform's voice upload endpoint or the caller's own tooling, and the helpers below only encode it.
 */

/** The text input forms. */
export type SpeechTextForm = 'qwen-custom' | 'qwen-design' | 'qwen-clone';

/** A qwen-clone voice profile, as signed: base64 strings (standard alphabet, padded). */
export interface SpeechVoicePrompt {
  /** `icl`: embedding, reference codes and transcript; `xvec`: embedding only. */
  readonly mode: 'icl' | 'xvec';
  /** spk_emb_dim little-endian bf16 values. */
  readonly spkEmb: string;
  /** icl only: T_ref x codebooks little-endian u16 codes, frame-major. */
  readonly refCodes?: string;
  /** icl only: the reference recording's transcript, not empty. */
  readonly refText?: string;
}

/** A text-form order input (§3). Which members it carries depends on the form. */
export interface SpeechTextOrderInput {
  readonly text: string;
  readonly language: string;
  /** qwen-custom only. */
  readonly voice?: string;
  /** qwen-custom (optional) and qwen-design (required). */
  readonly instruct?: string;
  /** qwen-clone only. */
  readonly voicePrompt?: SpeechVoicePrompt;
  /** In [0, 2^63). */
  readonly seed: bigint;
}

/** The input rules of the text forms (§3), in the order a reader applies them. */
export type SpeechTextInputRejection =
  | 'invalid_utf8'
  | 'not_json'
  | 'not_object'
  | 'duplicate_key'
  | 'unknown_key'
  | 'missing_key'
  | 'wrong_type'
  | 'text_empty'
  | 'voice_empty'
  | 'instruct_empty'
  | 'seed_format'
  | 'seed_range'
  | 'control_character'
  | 'reserved_sequence'
  | 'voice_prompt_malformed'
  | 'ref_text_empty'
  | 'spk_emb_encoding'
  | 'spk_emb_not_finite'
  | 'ref_codes_encoding';

/** Why a text-form task has no checker request (§4), in the order the rules apply. */
export type SpeechTextRequestRefusal =
  | 'work_units_not_registered'
  | 'spec_does_not_match_task_type'
  | 'language_not_registered'
  | 'voice_not_registered'
  | 'instruct_too_long'
  | 'spk_emb_dim'
  | 'spk_emb_out_of_range'
  | 'ref_text_too_long'
  | 'ref_frames_out_of_range'
  | 'ref_codes_out_of_range'
  | 'length_not_in_spec';

/** The full checker request of a text-form order (§4). */
export interface SpeechTextRequest {
  readonly requestId: string;
  readonly model: string;
  readonly maxUnits: number;
  readonly text: string;
  readonly language: string;
  readonly voice?: string;
  readonly instruct?: string;
  readonly voicePrompt?: SpeechVoicePrompt;
  readonly seed: bigint;
}

const SEED_LIMIT = 1n << 63n;
const MEMBERS: Record<SpeechTextForm, { readonly required: readonly string[]; readonly optional: readonly string[] }> = {
  'qwen-custom': { required: ['text', 'language', 'voice', 'seed'], optional: ['instruct'] },
  'qwen-design': { required: ['text', 'language', 'instruct', 'seed'], optional: [] },
  'qwen-clone': { required: ['text', 'language', 'voice_prompt', 'seed'], optional: [] },
};

/** Whether a speech input form is a text form. */
export function isSpeechTextForm(form: string): form is SpeechTextForm {
  return form === 'qwen-custom' || form === 'qwen-design' || form === 'qwen-clone';
}

// ---------------------------------------------------------------- base64 and the voice profile

const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

/** Standard padded base64 of bytes (RFC 4648 §4). */
export function base64Encode(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const a = bytes[i]!, b = bytes[i + 1], c = bytes[i + 2];
    const n = (a << 16) | ((b ?? 0) << 8) | (c ?? 0);
    out += B64[(n >> 18) & 63]! + B64[(n >> 12) & 63]! + (b === undefined ? '=' : B64[(n >> 6) & 63]!) + (c === undefined ? '=' : B64[n & 63]!);
  }
  return out;
}

/** Decodes canonical standard padded base64: the one encoding of the bytes, no whitespace. Undefined otherwise. */
export function base64DecodeCanonical(text: string): Uint8Array | undefined {
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(text)) return undefined;
  const pad = text.endsWith('==') ? 2 : text.endsWith('=') ? 1 : 0;
  const out = new Uint8Array((text.length / 4) * 3 - pad);
  let o = 0;
  for (let i = 0; i < text.length; i += 4) {
    const v = [0, 1, 2, 3].map((k) => (text[i + k] === '=' ? 0 : B64.indexOf(text[i + k]!)));
    const n = (v[0]! << 18) | (v[1]! << 12) | (v[2]! << 6) | v[3]!;
    if (o < out.length) out[o++] = (n >> 16) & 255;
    if (o < out.length) out[o++] = (n >> 8) & 255;
    if (o < out.length) out[o++] = n & 255;
  }
  return base64Encode(out) === text ? out : undefined;
}

/** The bf16 bit pattern of a number: the float32 rounded to nearest even on its top 16 bits (NaN kept NaN). */
export function bf16Bits(x: number): number {
  const f = new Float32Array([x]);
  const u = new Uint32Array(f.buffer)[0]!;
  if ((u & 0x7fffffff) > 0x7f800000) return ((u >>> 16) | 0x40) & 0xffff;
  return ((u + 0x7fff + ((u >>> 16) & 1)) >>> 16) & 0xffff;
}

function u16le(values: ArrayLike<number>): Uint8Array {
  const out = new Uint8Array(values.length * 2);
  for (let i = 0; i < values.length; i++) {
    const v = values[i]!;
    if (!Number.isInteger(v) || v < 0 || v > 0xffff) throw new RangeError(`value ${v} at ${i} is not a u16`);
    out[2 * i] = v & 0xff;
    out[2 * i + 1] = v >> 8;
  }
  return out;
}

/**
 * A voice profile from its parts: the speaker embedding as bf16 bit patterns (or numbers, rounded to
 * bf16), the reference codes frame by frame (icl), and the transcript (icl).
 */
export function encodeVoicePrompt(p: {
  readonly mode: 'icl' | 'xvec';
  readonly spkEmbBf16Bits?: ArrayLike<number>;
  readonly spkEmb?: ArrayLike<number>;
  readonly refCodes?: readonly (ArrayLike<number>)[];
  readonly refText?: string;
}): SpeechVoicePrompt {
  const bits = p.spkEmbBf16Bits ?? (p.spkEmb !== undefined ? Array.from(p.spkEmb, bf16Bits) : undefined);
  if (bits === undefined) throw new RangeError('a voice profile carries a speaker embedding');
  const spkEmb = base64Encode(u16le(bits));
  if (p.mode === 'xvec') return { mode: 'xvec', spkEmb };
  if (p.refCodes === undefined || p.refText === undefined) throw new RangeError('an icl voice profile carries reference codes and a transcript');
  const flat: number[] = [];
  for (const frame of p.refCodes) for (let i = 0; i < frame.length; i++) flat.push(frame[i]!);
  return { mode: 'icl', spkEmb, refCodes: base64Encode(u16le(flat)), refText: p.refText };
}

/** The decoded parts of a voice profile, or undefined when its base64 is not canonical. */
export function decodeVoicePrompt(p: SpeechVoicePrompt): { readonly spkEmbBf16Bits: Uint16Array; readonly refCodes?: Uint16Array } | undefined {
  const spk = base64DecodeCanonical(p.spkEmb);
  const codes = p.refCodes !== undefined ? base64DecodeCanonical(p.refCodes) : undefined;
  if (spk === undefined || spk.length % 2 !== 0 || (p.refCodes !== undefined && (codes === undefined || codes.length % 2 !== 0))) return undefined;
  const words = (b: Uint8Array) => {
    const out = new Uint16Array(b.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = b[2 * i]! | (b[2 * i + 1]! << 8);
    return out;
  };
  return codes !== undefined ? { spkEmbBf16Bits: words(spk), refCodes: words(codes) } : { spkEmbBf16Bits: words(spk) };
}

// ---------------------------------------------------------------- units

const WEIGHT3: readonly (readonly [number, number])[] = [
  [0x30, 0x39], [0xff10, 0xff19], [0x3400, 0x4dbf], [0x4e00, 0x9fff], [0xf900, 0xfaff], [0x20000, 0x3ffff],
];
const WEIGHT2: readonly (readonly [number, number])[] = [
  [0x3040, 0x30ff], [0x31f0, 0x31ff], [0xff66, 0xff9f], [0xac00, 0xd7af], [0x1100, 0x11ff], [0x3130, 0x318f],
];

/** Codes of one reference frame. */
export const QWEN_CODEBOOKS = 16;

/** The weighted length of a text input (§2): a Han ideograph or a decimal digit 3, a kana or a Hangul letter 2, any other code point 1. */
export function speechTextUnits(text: string): number {
  let n = 0;
  for (const ch of text) {
    const c = ch.codePointAt(0)!;
    n += WEIGHT3.some(([a, b]) => c >= a && c <= b) ? 3 : WEIGHT2.some(([a, b]) => c >= a && c <= b) ? 2 : 1;
  }
  return n;
}

// ---------------------------------------------------------------- the input

const utf8Strict = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

function anyDuplicate(v: JValue): boolean {
  if (v.kind === 'object') {
    const seen = new Set<string>();
    for (const [name, value] of v.members) {
      if (seen.has(name) || anyDuplicate(value)) return true;
      seen.add(name);
    }
  } else if (v.kind === 'other' && v.items !== undefined) {
    return v.items.some(anyDuplicate);
  }
  return false;
}

// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/;

function promptFrom(m: Map<string, string>): { readonly ok: true; readonly prompt: SpeechVoicePrompt } | { readonly ok: false; readonly reason: SpeechTextInputRejection } {
  const mode = m.get('mode');
  const keys = mode === 'icl' ? ['mode', 'spk_emb', 'ref_codes', 'ref_text'] : mode === 'xvec' ? ['mode', 'spk_emb'] : undefined;
  if (keys === undefined || m.size !== keys.length || !keys.every((k) => m.has(k))) return { ok: false, reason: 'voice_prompt_malformed' };
  if (mode === 'icl' && m.get('ref_text') === '') return { ok: false, reason: 'ref_text_empty' };
  const spk = base64DecodeCanonical(m.get('spk_emb')!);
  if (spk === undefined || spk.length === 0 || spk.length % 2 !== 0) return { ok: false, reason: 'spk_emb_encoding' };
  for (let i = 0; i < spk.length; i += 2) if ((spk[i + 1]! & 0x7f) === 0x7f && (spk[i]! & 0x80) === 0x80) return { ok: false, reason: 'spk_emb_not_finite' };
  if (mode === 'icl') {
    const codes = base64DecodeCanonical(m.get('ref_codes')!);
    if (codes === undefined || codes.length === 0 || codes.length % (2 * QWEN_CODEBOOKS) !== 0) return { ok: false, reason: 'ref_codes_encoding' };
    return { ok: true, prompt: { mode: 'icl', spkEmb: m.get('spk_emb')!, refCodes: m.get('ref_codes')!, refText: m.get('ref_text')! } };
  }
  return { ok: true, prompt: { mode: 'xvec', spkEmb: m.get('spk_emb')! } };
}

/**
 * Reads a text-form order input as the contract does (§3) for the entry's form: the members, or
 * the first rule the bytes break. The rules that need the registry belong to the request.
 */
export function parseSpeechTextOrderInput(bytes: Uint8Array, form: SpeechTextForm):
  | { readonly ok: true; readonly input: SpeechTextOrderInput }
  | { readonly ok: false; readonly reason: SpeechTextInputRejection } {
  const no = (reason: SpeechTextInputRejection) => ({ ok: false, reason }) as const;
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
  if (anyDuplicate(v)) return no('duplicate_key');
  const members = new Map<string, JValue>(v.members);
  const { required, optional } = MEMBERS[form];
  for (const name of members.keys()) if (!required.includes(name) && !optional.includes(name)) return no('unknown_key');
  for (const k of required) if (!members.has(k)) return no('missing_key');
  const order = [...required, ...optional].filter((k) => members.has(k));
  for (const k of order) {
    const kind = members.get(k)!.kind;
    if (k === 'voice_prompt' ? kind !== 'object' : kind !== 'string') return no('wrong_type');
  }
  const vp = members.get('voice_prompt') as JObj | undefined;
  if (vp !== undefined && vp.members.some(([, x]) => x.kind !== 'string')) return no('voice_prompt_malformed');
  const strs = new Map<string, JStr>();
  for (const k of order) if (k !== 'voice_prompt') strs.set(k, members.get(k) as JStr);
  for (const s of strs.values()) if (!s.wellFormed) return no('invalid_utf8');
  // The parser marks a name with an unpaired surrogate by a leading lone surrogate.
  if (vp !== undefined && vp.members.some(([name, x]) => !isWellFormedUtf16(name) || !(x as JStr).wellFormed)) return no('invalid_utf8');
  for (const k of ['text', 'voice', 'instruct'] as const) {
    if (strs.get(k)?.text === '') return no(`${k}_empty`);
  }
  const seed = strs.get('seed')!.text;
  if (!/^(?:0|[1-9][0-9]*)$/.test(seed)) return no('seed_format');
  const seedValue = BigInt(seed);
  if (seedValue >= SEED_LIMIT) return no('seed_range');
  const pm = new Map<string, string>((vp?.members ?? []).map(([name, x]) => [name, (x as JStr).text]));
  const prose = [strs.get('text')!.text, ...(strs.has('instruct') ? [strs.get('instruct')!.text] : []), ...(pm.has('ref_text') ? [pm.get('ref_text')!] : [])];
  if (prose.some((t) => CONTROL.test(t))) return no('control_character');
  if (prose.some((t) => t.includes('<|') || t.includes('|>'))) return no('reserved_sequence');
  let voicePrompt: SpeechVoicePrompt | undefined;
  if (form === 'qwen-clone') {
    const r = promptFrom(pm);
    if (!r.ok) return r;
    voicePrompt = r.prompt;
  }
  const input: SpeechTextOrderInput = {
    text: strs.get('text')!.text,
    language: strs.get('language')!.text,
    ...(strs.has('voice') ? { voice: strs.get('voice')!.text } : {}),
    ...(strs.has('instruct') ? { instruct: strs.get('instruct')!.text } : {}),
    ...(voicePrompt !== undefined ? { voicePrompt } : {}),
    seed: seedValue,
  };
  return { ok: true, input };
}

function textInputRejection(i: SpeechTextOrderInput, form: SpeechTextForm): SpeechTextInputRejection | undefined {
  const allowed = { 'qwen-custom': ['voice', 'instruct'], 'qwen-design': ['instruct'], 'qwen-clone': ['voicePrompt'] }[form];
  for (const k of ['voice', 'instruct', 'voicePrompt'] as const) if (i[k] !== undefined && !allowed.includes(k)) return 'unknown_key';
  if ((form === 'qwen-custom' && i.voice === undefined) || (form === 'qwen-design' && i.instruct === undefined) || (form === 'qwen-clone' && i.voicePrompt === undefined)) return 'missing_key';
  const strings = [i.text, i.language, i.voice, i.instruct].filter((s) => s !== undefined);
  if (strings.some((s) => typeof s !== 'string') || typeof i.seed !== 'bigint') return 'wrong_type';
  if (i.seed < 0n || i.seed >= SEED_LIMIT) return 'seed_range';
  // Every other rule is the reader's: write the bytes and read them back.
  const r = parseSpeechTextOrderInput(new TextEncoder().encode(writeInput(i)), form);
  return r.ok ? undefined : r.reason;
}

function writeInput(input: SpeechTextOrderInput): string {
  const parts: string[] = [];
  if (input.instruct !== undefined) parts.push(`"instruct":${JSON.stringify(input.instruct)}`);
  parts.push(`"language":${JSON.stringify(input.language)}`, `"seed":"${input.seed}"`, `"text":${JSON.stringify(input.text)}`);
  if (input.voice !== undefined) parts.push(`"voice":${JSON.stringify(input.voice)}`);
  if (input.voicePrompt !== undefined) parts.push(`"voice_prompt":${promptJson(input.voicePrompt)}`);
  return `{${parts.join(',')}}`;
}

function promptJson(p: SpeechVoicePrompt): string {
  const parts = [`"mode":${JSON.stringify(p.mode)}`];
  if (p.refCodes !== undefined) parts.push(`"ref_codes":${JSON.stringify(p.refCodes)}`);
  if (p.refText !== undefined) parts.push(`"ref_text":${JSON.stringify(p.refText)}`);
  parts.push(`"spk_emb":${JSON.stringify(p.spkEmb)}`);
  return `{${parts.join(',')}}`;
}

/**
 * The order input's bytes for a complete text-form input: compact JSON, members in sorted order,
 * seed as a decimal string. Throws SDK_LOCAL_SPEECH_INPUT_INVALID (`details.reason`) for an input a
 * reader would refuse. input_hash is the SHA-256 of these bytes.
 */
export function speechTextOrderInputJson(input: SpeechTextOrderInput, form: SpeechTextForm): string {
  const reason = textInputRejection(input, form);
  if (reason !== undefined) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SPEECH_INPUT_INVALID', `speech order input: ${reason}`, { details: { reason } });
  }
  return writeInput(input);
}

// ---------------------------------------------------------------- the request

/** The value of a bf16 bit pattern. */
function bf16Value(bits: number): number {
  return new Float32Array(new Uint32Array([bits << 16]).buffer)[0]!;
}

/**
 * The CPU structural check of a voice profile against a qwen-clone entry (§4): the embedding's size,
 * every |x| within the bound, the transcript's weighted length, the reference frames, the codes. The
 * profile is one parseSpeechTextOrderInput accepted (canonical base64, finite values, whole frames).
 */
export function speechVoicePromptRefusal(model: SpeechModel, p: SpeechVoicePrompt): SpeechTextRequestRefusal | undefined {
  const lim = model.voiceProfile;
  const d = decodeVoicePrompt(p);
  if (lim === undefined || d === undefined || d.spkEmbBf16Bits.length !== lim.spkEmbDim) return 'spk_emb_dim';
  if (Array.from(d.spkEmbBf16Bits).some((b) => Math.abs(bf16Value(b)) > lim.spkEmbAbsMax)) return 'spk_emb_out_of_range';
  if (p.mode !== 'icl') return undefined;
  if (speechTextUnits(p.refText!) > lim.refTextMaxUnits) return 'ref_text_too_long';
  const frames = Math.floor(d.refCodes!.length / QWEN_CODEBOOKS);
  if (frames < lim.refFrames[0] || frames > lim.refFrames[1]) return 'ref_frames_out_of_range';
  if (d.refCodes!.some((c) => c >= lim.codebookSize)) return 'ref_codes_out_of_range';
  return undefined;
}

/** The first refusal of §4 after W and the task type, for a text-form input against an entry and one of its open specs. */
export function speechTextInputRefusal(model: SpeechModel, spec: SpeechSpec, input: SpeechTextOrderInput): SpeechTextRequestRefusal | undefined {
  if (!(model.languages ?? []).includes(input.language)) return 'language_not_registered';
  if (model.input === 'qwen-custom' && !model.voices.includes(input.voice ?? '')) return 'voice_not_registered';
  if (input.instruct !== undefined && speechTextUnits(input.instruct) > (model.instructMax ?? 0)) return 'instruct_too_long';
  if (model.input === 'qwen-clone') {
    const r = speechVoicePromptRefusal(model, input.voicePrompt!);
    if (r !== undefined) return r;
  }
  const units = speechTextUnits(input.text);
  if (units > spec.maxUnits) return 'length_not_in_spec';
  if (model.specs.some((o) => o.workUnits !== undefined && o.maxUnits < spec.maxUnits && o.maxUnits >= units)) return 'length_not_in_spec';
  return undefined;
}

/** The open spec an order for this text must name: the smallest open max_units at least its weighted length. */
export function speechSpecForText(model: SpeechModel, text: string): SpeechSpec | undefined {
  const units = speechTextUnits(text);
  let best: SpeechSpec | undefined;
  for (const s of model.specs) {
    if (s.workUnits === undefined || s.maxUnits < units) continue;
    if (best === undefined || s.maxUnits < best.maxUnits) best = s;
  }
  return best;
}

/**
 * The full checker request of a text-form task (§4), or the first reason it has none: the entry
 * whose model id is `registrationHash`, its form, the open spec whose W is the order's
 * max_output_tokens, the task id and the input bytes, read by the entry's form.
 */
export function speechTextRequestFor(p: {
  readonly registryJson: unknown;
  readonly registrationHash: string;
  readonly taskType: number | string;
  readonly workUnits: number | bigint;
  readonly taskId: string;
  readonly inputBytes: Uint8Array;
}): { readonly ok: true; readonly request: SpeechTextRequest; readonly spec: SpeechSpec; readonly model: SpeechRegisteredModel; readonly units: number }
  | { readonly ok: false; readonly reason: SpeechTextRequestRefusal | SpeechTextInputRejection } {
  const hit = entryForRegistration(p.registryJson, p.registrationHash);
  const sp = hit.entry['speech'];
  const form = typeof sp === 'object' && sp !== null ? (sp as Record<string, unknown>)['input'] : undefined;
  if (typeof form !== 'string' || !isSpeechTextForm(form)) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SPEECH_MODEL_NOT_REGISTERED', `registry entry ${hit.name} has no text input form`);
  }
  const parsed = parseSpeechTextOrderInput(p.inputBytes, form);
  if (!parsed.ok) return parsed;
  const w = BigInt(p.workUnits);
  const model = speechModelFromEntry(hit.name, hit.entry);
  const spec = model.specs.find((s) => s.workUnits !== undefined && BigInt(s.workUnits) === w);
  if (spec === undefined) return { ok: false, reason: 'work_units_not_registered' };
  if (taskTypeNumber(p.taskType) !== SPEECH_TASK_TYPE) return { ok: false, reason: 'spec_does_not_match_task_type' };
  const reason = speechTextInputRefusal(model, spec, parsed.input);
  if (reason !== undefined) return { ok: false, reason };
  const i = parsed.input;
  return {
    ok: true,
    request: {
      requestId: imgvidRequestId(p.taskId), model: hit.name, maxUnits: spec.maxUnits, text: i.text, language: i.language,
      ...(i.voice !== undefined ? { voice: i.voice } : {}), ...(i.instruct !== undefined ? { instruct: i.instruct } : {}),
      ...(i.voicePrompt !== undefined ? { voicePrompt: i.voicePrompt } : {}), seed: i.seed,
    },
    spec,
    model: { envClassId: hit.envClassId, name: hit.name, model, modelId: hit.modelId },
    units: speechTextUnits(i.text),
  };
}

/** The request as checker canonical JSON: sorted keys, seed as an exact JSON integer. */
export function speechTextRequestJson(req: SpeechTextRequest): string {
  const parts: string[] = [];
  if (req.instruct !== undefined) parts.push(`"instruct":${JSON.stringify(req.instruct)}`);
  parts.push(`"language":${JSON.stringify(req.language)}`, `"max_units":${req.maxUnits}`, `"model":${JSON.stringify(req.model)}`,
    `"request_id":${JSON.stringify(req.requestId)}`, `"seed":${req.seed}`, `"text":${JSON.stringify(req.text)}`);
  if (req.voice !== undefined) parts.push(`"voice":${JSON.stringify(req.voice)}`);
  if (req.voicePrompt !== undefined) parts.push(`"voice_prompt":${promptJson(req.voicePrompt)}`);
  return `{${parts.join(',')}}`;
}

/** The speech fields of a text-form order (as speechOrderParts for phonemes). */
export interface SpeechTextOrderParts extends Omit<SpeechOrderParts, 'input'> {
  readonly input: SpeechTextOrderInput;
  readonly form: SpeechTextForm;
}

/**
 * The speech fields of an order for a registered text-form entry: the smallest open spec that fits
 * the text's weighted length (or, with `workUnits`, that spec checked against the same rule), the
 * input bytes and the generation params. SDK_LOCAL_SPEECH_INPUT_INVALID for an input a reader
 * would refuse, SDK_LOCAL_SPEECH_REQUEST_INVALID (`details.reason`) for one the registry refuses.
 */
export function speechTextOrderParts(p: {
  readonly registered: SpeechRegisteredModel;
  readonly input: SpeechTextOrderInput;
  readonly workUnits?: number | bigint;
}): SpeechTextOrderParts {
  const model = p.registered.model;
  const form = model.input;
  if (!isSpeechTextForm(form)) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SPEECH_REQUEST_INVALID', `speech entry ${p.registered.name} takes phonemes, not text`, { details: { reason: 'spec_does_not_match_task_type' } });
  }
  const json = speechTextOrderInputJson(p.input, form);
  const refuse = (reason: SpeechTextRequestRefusal): TrueOpenError =>
    new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SPEECH_REQUEST_INVALID', `speech request: ${reason}`, { details: { reason } });
  let spec: SpeechSpec | undefined;
  if (p.workUnits !== undefined) {
    const w = BigInt(p.workUnits);
    spec = model.specs.find((s) => s.workUnits !== undefined && BigInt(s.workUnits) === w);
  } else {
    spec = speechSpecForText(model, p.input.text) ?? model.specs.filter((s) => s.workUnits !== undefined).sort((a, b) => b.maxUnits - a.maxUnits)[0];
  }
  if (spec === undefined) throw refuse('work_units_not_registered');
  const reason = speechTextInputRefusal(model, spec, p.input);
  if (reason !== undefined) throw refuse(reason);
  return {
    taskType: SPEECH_TASK_TYPE,
    payload: new TextEncoder().encode(json),
    generationParams: diffusionGenerationParams(BigInt(spec.workUnits!)),
    inputMediaType: 'application/json',
    spec,
    units: speechTextUnits(p.input.text),
    input: p.input,
    form,
  };
}
