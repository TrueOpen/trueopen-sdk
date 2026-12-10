import { createCipheriv, createDecipheriv } from 'node:crypto';
import { secp256k1 } from '@noble/curves/secp256k1';
import { randomBytes } from '@noble/hashes/utils';
import { canonicalHashBytes, uint64BE } from '../codec/domain-hash';
import { sha256 } from '../codec/hash';
import { TrueOpenError } from '../errors/errors';
import { JsonParser, NotJson } from '../imgvid/order-input';
import type { JValue } from '../imgvid/order-input';
import { isWellFormedUtf16 } from '../imgvid/request';
import type { SpeechVoicePrompt } from '../imgvid/speech-qwen';
import { base64ToBytes } from '../codec/wire';
import { ethSecp256k1Address } from '../signer/eth-secp256k1';
import type { Secp256k1DigestSigner } from '../signer/secp256k1';
import { signSecp256k1DigestCompact64, verifySecp256k1DigestCompact64 } from './sublease';

const enc = new TextEncoder();
const utf8Strict = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const SEED_LIMIT = 1n << 63n;
const MAX_UINT64 = 0xffff_ffff_ffff_ffffn;
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/;

/** `shared.v1.TaskType.TASK_TYPE_SPEECH_TRANSCRIPTION` (`10`) for `SPEECH_TRANSCRIBE_V1`. */
export const TASK_TYPE_SPEECH_TRANSCRIPTION = 10 as const;

/** ADR-0047 v4.0 verification & execution track identifiers. */
export const ADR0047_TRACK = {
  SLP9: 'slp9',
  SLP9_VL: 'slp9-vl',
  SLP9_ENC: 'slp9-enc',
  IVC4: 'ivc4',
  SPEECH_TRANSCRIBE_V1: 'SPEECH_TRANSCRIBE_V1',
  IVC_STEP_SAMPLE_V1: 'IVC_STEP_SAMPLE_V1',
} as const;

export type ADR0047TrackId = (typeof ADR0047_TRACK)[keyof typeof ADR0047_TRACK];

/** ADR-0047 v4.0 activation quantization spheres. */
export const ADR0047_QUANT_SPHERE = {
  W8A16: 'W8A16',
  W8A8_E4M3_G128: 'W8A8_E4M3_G128',
} as const;

export type ADR0047QuantSphere = (typeof ADR0047_QUANT_SPHERE)[keyof typeof ADR0047_QUANT_SPHERE];

/** Homogeneous hardware/software environment class matching sentinel. */
export const IVC_ENV_CLASS_MATCH = 'IVC_ENV_CLASS_MATCH' as const;

export function isADR0047TrackId(value: string): value is ADR0047TrackId {
  return (Object.values(ADR0047_TRACK) as readonly string[]).includes(value);
}

export function isADR0047QuantSphere(value: string): value is ADR0047QuantSphere {
  return (Object.values(ADR0047_QUANT_SPHERE) as readonly string[]).includes(value);
}

/** Supported content-addressed multimodal Media CAS namespaces (`cas/<kind>/<sha256>`). */
export const MEDIA_CAS_KINDS = ['video', 'image', 'audio-in', 'audio-out', 'lora', 'voice', 'ref'] as const;
export type MediaCasKind = (typeof MEDIA_CAS_KINDS)[number];

export interface MediaCasDescriptor {
  readonly kind: MediaCasKind;
  /** Lowercase 64-character SHA-256 hex (32 bytes, without `0x` prefix). */
  readonly sha256Hex: string;
  /** Canonical CAS URI `cas/<kind>/<sha256Hex>`. */
  readonly uri: string;
  readonly mediaType?: string;
  readonly byteLength?: number;
}

function bytesToLowerHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, '0');
  }
  return out;
}

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function normalizeHash32Bytes(value: Uint8Array | string, field: string): Uint8Array {
  if (value instanceof Uint8Array) {
    if (value.length !== 32) {
      throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_CAS_HASH_INVALID', `${field} must be 32 bytes, got ${value.length}`);
    }
    return new Uint8Array(value);
  }
  return hexToBytes(normalizeSha256Hex32(value, field));
}

function hasDuplicateJsonKeys(v: JValue): boolean {
  if (v.kind === 'object') {
    const seen = new Set<string>();
    for (const [name, child] of v.members) {
      if (seen.has(name) || hasDuplicateJsonKeys(child)) return true;
      seen.add(name);
    }
  } else if (v.kind === 'other' && v.items !== undefined) {
    return v.items.some(hasDuplicateJsonKeys);
  }
  return false;
}

function parseStrictUniqueJsonObject(text: string, label: string): Record<string, unknown> {
  const p = new JsonParser(text);
  let ast: JValue;
  try {
    ast = p.value();
    p.space();
    if (p.pos !== text.length) throw new NotJson();
  } catch (cause) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SPEECH_INPUT_INVALID', `invalid ${label} JSON`, { cause });
  }
  if (ast.kind !== 'object') {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SPEECH_INPUT_INVALID', `${label} input must be a JSON object`);
  }
  if (hasDuplicateJsonKeys(ast)) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SPEECH_INPUT_INVALID', `duplicate key in ${label} JSON`);
  }
  return JSON.parse(text) as Record<string, unknown>;
}

/** Normalizes a 32-byte SHA-256 (`Uint8Array` or 64-char hex with optional `0x`) into lowercase 64-char hex. */
export function normalizeSha256Hex32(value: Uint8Array | string, field: string = 'sha256'): string {
  if (value instanceof Uint8Array) {
    if (value.length !== 32) {
      throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_CAS_HASH_INVALID', `${field} must be 32 bytes, got ${value.length}`);
    }
    return bytesToLowerHex(value);
  }
  if (typeof value !== 'string') {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_CAS_HASH_INVALID', `${field} must be a 32-byte hex string`);
  }
  const clean = value.startsWith('0x') || value.startsWith('0X') ? value.slice(2) : value;
  if (!/^[0-9a-fA-F]{64}$/.test(clean)) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_CAS_HASH_INVALID', `${field} must be 64 hex characters`);
  }
  return clean.toLowerCase();
}

export function isMediaCasKind(kind: string): kind is MediaCasKind {
  return (MEDIA_CAS_KINDS as readonly string[]).includes(kind);
}

/**
 * Builds and validates a content-addressed multimodal `MediaCasDescriptor` (`cas/<kind>/<sha256>`).
 * When `bytes` is provided, computes SHA-256 over `bytes` (and cross-checks `sha256` if both are supplied).
 */
export function buildMediaCasDescriptor(input: {
  readonly kind: MediaCasKind;
  readonly sha256?: Uint8Array | string;
  readonly bytes?: Uint8Array;
  readonly mediaType?: string;
  readonly byteLength?: number;
}): MediaCasDescriptor {
  if (!isMediaCasKind(input.kind)) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_CAS_URI_INVALID', `unsupported Media CAS kind: ${String(input.kind)}`);
  }
  let sha256Hex: string;
  let byteLength = input.byteLength;
  if (input.bytes !== undefined) {
    const computed = bytesToLowerHex(sha256(input.bytes));
    if (input.sha256 !== undefined) {
      const provided = normalizeSha256Hex32(input.sha256, 'sha256');
      if (provided !== computed) {
        throw new TrueOpenError(
          'SDK_LOCAL',
          'SDK_LOCAL_CAS_HASH_MISMATCH',
          `CAS blob SHA-256 ${computed} does not match expected ${provided}`,
        );
      }
    }
    sha256Hex = computed;
    if (byteLength !== undefined && byteLength !== input.bytes.length) {
      throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_CAS_URI_INVALID', 'byteLength does not match bytes.length');
    }
    byteLength = input.bytes.length;
  } else if (input.sha256 !== undefined) {
    sha256Hex = normalizeSha256Hex32(input.sha256, 'sha256');
  } else {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_CAS_HASH_INVALID', 'buildMediaCasDescriptor requires sha256 or bytes');
  }
  if (byteLength !== undefined && (!Number.isInteger(byteLength) || byteLength < 0)) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_CAS_URI_INVALID', 'byteLength must be a non-negative integer');
  }
  return {
    kind: input.kind,
    sha256Hex,
    uri: `cas/${input.kind}/${sha256Hex}`,
    ...(input.mediaType !== undefined ? { mediaType: input.mediaType } : {}),
    ...(byteLength !== undefined ? { byteLength } : {}),
  };
}

/** Strictly parses a canonical `cas/<kind>/<64-lowercase-hex>` URI into a `MediaCasDescriptor`. */
export function parseMediaCasUri(uri: string): MediaCasDescriptor {
  const m = /^cas\/([a-z-]+)\/([0-9a-f]{64})$/.exec(uri);
  if (!m) {
    throw new TrueOpenError(
      'SDK_LOCAL',
      'SDK_LOCAL_CAS_URI_INVALID',
      `invalid canonical Media CAS URI ${JSON.stringify(uri)} (expected cas/<kind>/<64-lowercase-hex>)`,
    );
  }
  const kind = m[1]!;
  const sha256Hex = m[2]!;
  if (!isMediaCasKind(kind)) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_CAS_URI_INVALID', `unsupported Media CAS kind ${JSON.stringify(kind)}`);
  }
  return {
    kind,
    sha256Hex,
    uri: `cas/${kind}/${sha256Hex}`,
  };
}

/**
 * Serializes a `SpeechVoicePrompt` into canonical off-chain CAS blob bytes and returns its
 * 32-byte lowercase hex `voicePromptSha256` + `cas/voice/<sha256>` descriptor so plaintext
 * `spk_emb` / `ref_codes` are uploaded once to Media CAS and NEVER embedded inline in `Qwen3-TTS` orders.
 */
export function hashSpeechVoicePromptForCas(voicePromptOrBytes: SpeechVoicePrompt | Uint8Array): {
  readonly voicePromptSha256: string;
  readonly voicePromptBytes: Uint8Array;
  readonly cas: MediaCasDescriptor;
} {
  let voicePromptBytes: Uint8Array;
  if (voicePromptOrBytes instanceof Uint8Array) {
    if (voicePromptOrBytes.length === 0) {
      throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_CAS_HASH_INVALID', 'voice prompt CAS bytes must not be empty');
    }
    voicePromptBytes = new Uint8Array(voicePromptOrBytes);
  } else {
    const parts = [`"mode":${JSON.stringify(voicePromptOrBytes.mode)}`];
    if (voicePromptOrBytes.refCodes !== undefined) parts.push(`"ref_codes":${JSON.stringify(voicePromptOrBytes.refCodes)}`);
    if (voicePromptOrBytes.refText !== undefined) parts.push(`"ref_text":${JSON.stringify(voicePromptOrBytes.refText)}`);
    parts.push(`"spk_emb":${JSON.stringify(voicePromptOrBytes.spkEmb)}`);
    voicePromptBytes = enc.encode(`{${parts.join(',')}}`);
  }
  const cas = buildMediaCasDescriptor({
    kind: 'voice',
    bytes: voicePromptBytes,
    mediaType: 'application/vnd.trueopen.voice-prompt+json',
  });
  return {
    voicePromptSha256: cas.sha256Hex,
    voicePromptBytes,
    cas,
  };
}

const FORBIDDEN_INLINE_VOICE_KEYS = [
  'voicePrompt',
  'voice_prompt',
  'spkEmb',
  'spk_emb',
  'refCodes',
  'ref_codes',
] as const;

function assertNoInlineVoicePromptFields(obj: Record<string, unknown>): void {
  for (const key of FORBIDDEN_INLINE_VOICE_KEYS) {
    if (key in obj && obj[key] !== undefined) {
      throw new TrueOpenError(
        'SDK_LOCAL',
        'SDK_LOCAL_INLINE_VOICE_PROMPT_FORBIDDEN',
        `ADR-0047 forbids inline plaintext ${key} in Qwen3-TTS clone orders; pass 32-byte hex voice_prompt_sha256 instead`,
        { details: { forbiddenKey: key } },
      );
    }
  }
}

export interface QwenCloneCasOrderInputRequest {
  readonly text: string;
  readonly language: string;
  /** 32-byte SHA-256 (`Uint8Array` or 64-char hex) of the CAS voice prompt blob. */
  readonly voicePromptSha256?: Uint8Array | string;
  /** Optional `cas/voice/<sha256>` descriptor or URI used strictly to derive/cross-check `voice_prompt_sha256` (never serialized into `TaskOrder.input`). */
  readonly voicePromptCas?: MediaCasDescriptor | string;
  /** Seed in `[0, 2^63)`. */
  readonly seed: bigint | number;
}

/**
 * Exact 4-key ADR-0047 `qwen-clone` order input aligned 100% with
 * `imgvid-check/ivc_audio/qwen_input.py` (`KEYS_ADR0047["qwen-clone"]`) and `:3110` `chain-orders.ts`:
 * `{"text", "language", "seed", "voice_prompt_sha256"}` (NEVER `"voice_prompt_cas"`).
 */
export interface QwenCloneCasOrderInput {
  readonly text: string;
  readonly language: string;
  /** 32-byte lowercase 64-hex SHA-256 of the off-chain CAS voice prompt. */
  readonly voicePromptSha256: string;
  readonly seed: bigint;
}

export interface EncodedCasOrderInput<T> {
  readonly input: T;
  readonly json: string;
  readonly payload: Uint8Array;
  readonly inputHash: Uint8Array;
  readonly inputHashHex: string;
  /** Resolved off-chain `MediaCasDescriptor` metadata (NOT embedded inside `input` or `json`). */
  readonly cas?: MediaCasDescriptor;
}

function validateSafeProse(field: string, value: string): void {
  if (typeof value !== 'string' || value.length === 0) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SPEECH_INPUT_INVALID', `${field} must be a non-empty string`);
  }
  if (!isWellFormedUtf16(value)) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SPEECH_INPUT_INVALID', `${field} contains unpaired UTF-16 surrogates`);
  }
  if (CONTROL.test(value)) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SPEECH_INPUT_INVALID', `${field} contains forbidden control characters`);
  }
  if (value.includes('<|') || value.includes('|>')) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SPEECH_INPUT_INVALID', `${field} contains reserved token sequence`);
  }
}

function normalizeSeed63(seed: bigint | number): bigint {
  let s: bigint;
  if (typeof seed === 'bigint') {
    s = seed;
  } else if (typeof seed === 'number' && Number.isInteger(seed) && seed >= 0) {
    s = BigInt(seed);
  } else {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SPEECH_INPUT_INVALID', 'seed must be an integer in [0, 2^63)');
  }
  if (s < 0n || s >= SEED_LIMIT) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SPEECH_INPUT_INVALID', 'seed is outside [0, 2^63)');
  }
  return s;
}

/**
 * Builds an ADR-0047 `Qwen3-TTS` voice-clone `TaskOrder.input` containing ONLY the 4 exact keys
 * `{"language", "seed", "text", "voice_prompt_sha256"}` aligned 100% with
 * `imgvid-check/ivc_audio/qwen_input.py` (`KEYS_ADR0047["qwen-clone"]`) and `:3110` `chain-orders.ts`.
 * Strictly forbids `"voice_prompt_cas"` and inline plaintext `voice_prompt` (`spk_emb` / `ref_codes`).
 */
export function buildQwenCloneCasOrderInput(
  request: QwenCloneCasOrderInputRequest & Record<string, unknown>,
): EncodedCasOrderInput<QwenCloneCasOrderInput> {
  assertNoInlineVoicePromptFields(request);
  if ('voice_prompt_cas' in request && request['voice_prompt_cas'] !== undefined) {
    throw new TrueOpenError(
      'SDK_LOCAL',
      'SDK_LOCAL_SPEECH_INPUT_INVALID',
      'Qwen3-TTS clone order input forbids "voice_prompt_cas" key; pass voicePromptSha256 (or voicePromptCas helper option)',
    );
  }
  validateSafeProse('text', request.text);
  validateSafeProse('language', request.language);
  const seed = normalizeSeed63(request.seed);

  let casDesc: MediaCasDescriptor | undefined;
  if (request.voicePromptCas !== undefined) {
    casDesc =
      typeof request.voicePromptCas === 'string'
        ? parseMediaCasUri(request.voicePromptCas)
        : parseMediaCasUri(request.voicePromptCas.uri);
    if (casDesc.kind !== 'voice') {
      throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_CAS_URI_INVALID', `voicePromptCas kind must be "voice", got ${casDesc.kind}`);
    }
    if (typeof request.voicePromptCas !== 'string') {
      casDesc = {
        ...casDesc,
        ...(request.voicePromptCas.mediaType !== undefined ? { mediaType: request.voicePromptCas.mediaType } : {}),
        ...(request.voicePromptCas.byteLength !== undefined ? { byteLength: request.voicePromptCas.byteLength } : {}),
      };
    }
  }

  let shaHex: string;
  if (request.voicePromptSha256 !== undefined) {
    shaHex = normalizeSha256Hex32(request.voicePromptSha256, 'voicePromptSha256');
    if (casDesc !== undefined && casDesc.sha256Hex !== shaHex) {
      throw new TrueOpenError(
        'SDK_LOCAL',
        'SDK_LOCAL_CAS_HASH_MISMATCH',
        `voicePromptSha256 ${shaHex} does not match voicePromptCas ${casDesc.sha256Hex}`,
      );
    }
  } else if (casDesc !== undefined) {
    shaHex = casDesc.sha256Hex;
  } else {
    throw new TrueOpenError(
      'SDK_LOCAL',
      'SDK_LOCAL_SPEECH_INPUT_INVALID',
      'Qwen3-TTS clone order requires voicePromptSha256 or voicePromptCas',
    );
  }

  const resolvedCas = casDesc ?? buildMediaCasDescriptor({ kind: 'voice', sha256: shaHex });
  const input: QwenCloneCasOrderInput = {
    text: request.text,
    language: request.language,
    voicePromptSha256: shaHex,
    seed,
  };
  // Canonical compact JSON with ONLY the 4 exact lexicographically sorted keys:
  // {"language","seed","text","voice_prompt_sha256"} (NEVER "voice_prompt_cas"!).
  const json =
    `{"language":${JSON.stringify(input.language)},` +
    `"seed":"${input.seed}",` +
    `"text":${JSON.stringify(input.text)},` +
    `"voice_prompt_sha256":${JSON.stringify(shaHex)}}`;
  const payload = enc.encode(json);
  const inputHash = sha256(payload);
  return {
    input,
    json,
    payload,
    inputHash,
    inputHashHex: bytesToLowerHex(inputHash),
    cas: resolvedCas,
  };
}

/**
 * Parses and validates an ADR-0047 `Qwen3-TTS` clone CAS order input payload,
 * requiring the exact 4 keys `{"text", "language", "seed", "voice_prompt_sha256"}`
 * and strictly rejecting `"voice_prompt_cas"`, `"voice_prompt"`, `"spk_emb"`, or `"ref_codes"`.
 */
export function parseQwenCloneCasOrderInput(bytesOrJson: Uint8Array | string): QwenCloneCasOrderInput {
  let text: string;
  try {
    text = typeof bytesOrJson === 'string' ? bytesOrJson : utf8Strict.decode(bytesOrJson);
  } catch (cause) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SPEECH_INPUT_INVALID', 'invalid UTF-8 in Qwen clone CAS order', { cause });
  }
  const rec = parseStrictUniqueJsonObject(text, 'Qwen clone CAS order');
  assertNoInlineVoicePromptFields(rec);

  const allowedKeys = new Set(['language', 'seed', 'text', 'voice_prompt_sha256']);
  const keys = Object.keys(rec);
  for (const k of keys) {
    if (!allowedKeys.has(k)) {
      throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SPEECH_INPUT_INVALID', `unknown key ${JSON.stringify(k)} in Qwen clone CAS order`);
    }
  }
  if (
    keys.length !== 4 ||
    typeof rec['text'] !== 'string' ||
    typeof rec['language'] !== 'string' ||
    typeof rec['seed'] !== 'string' ||
    typeof rec['voice_prompt_sha256'] !== 'string'
  ) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SPEECH_INPUT_INVALID', 'missing or non-string required field in Qwen clone CAS order');
  }
  if (!/^(?:0|[1-9][0-9]*)$/.test(rec['seed'])) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SPEECH_INPUT_INVALID', 'seed must be a canonical non-negative decimal string');
  }
  if (!/^[0-9a-f]{64}$/.test(rec['voice_prompt_sha256'])) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_CAS_HASH_INVALID', 'voice_prompt_sha256 must be 64 lowercase hex chars');
  }
  validateSafeProse('text', rec['text']);
  validateSafeProse('language', rec['language']);
  const seed = normalizeSeed63(BigInt(rec['seed']));
  return {
    text: rec['text'],
    language: rec['language'],
    voicePromptSha256: rec['voice_prompt_sha256'],
    seed,
  };
}

/** Supported `SPEECH_TRANSCRIBE_V1` deterministic tasks matching `imgvid-check/ivc_audio/transcribe.py`. */
export type SpeechTranscribeTask = 'transcribe' | 'translate';

export interface SpeechTranscribeCasOrderInputRequest {
  readonly audioSha256?: Uint8Array | string;
  /** Optional `cas/audio-in/<sha256>` descriptor or URI used strictly to derive/cross-check `audio_sha256` (never serialized into `TaskOrder.input`). */
  readonly audioCas?: MediaCasDescriptor | string;
  /** `"transcribe"` (default) or `"translate"`. */
  readonly task?: SpeechTranscribeTask;
  /** Explicit registered language (e.g. `"en"` or `"zh"`); `"auto"` is strictly forbidden! */
  readonly language: string;
  /** Greedy ASR temperature in milli-units; must be `0` (defaults to `0`). */
  readonly temperatureMilli?: 0;
}

/**
 * Exact 4-key ADR-0047 `SPEECH_TRANSCRIBE_V1` order input aligned 100% with
 * `imgvid-check/ivc_audio/transcribe.py`:
 * `{"audio_sha256", "task", "language", "temperature_milli": 0}` (NEVER `"audio_cas"`, `"track"`, or `language: "auto"`).
 */
export interface SpeechTranscribeCasOrderInput {
  readonly audioSha256: string;
  readonly task: SpeechTranscribeTask;
  readonly language: string;
  readonly temperatureMilli: 0;
}

function validateSpeechTranscribeLanguage(language: unknown): string {
  if (typeof language !== 'string' || language.trim().length === 0 || language.trim() !== language) {
    throw new TrueOpenError(
      'SDK_LOCAL',
      'SDK_LOCAL_SPEECH_INPUT_INVALID',
      'SPEECH_TRANSCRIBE_V1 requires an explicit canonical registered language (e.g. "en" or "zh")',
    );
  }
  validateSafeProse('language', language);
  if (language.toLowerCase() === 'auto') {
    throw new TrueOpenError(
      'SDK_LOCAL',
      'SDK_LOCAL_SPEECH_INPUT_INVALID',
      'SPEECH_TRANSCRIBE_V1 forbids language "auto"; specify an explicit registered language (e.g. "en" or "zh")',
    );
  }
  return language;
}

function validateSpeechTranscribeTask(task: unknown): SpeechTranscribeTask {
  if (task !== 'transcribe' && task !== 'translate') {
    throw new TrueOpenError(
      'SDK_LOCAL',
      'SDK_LOCAL_SPEECH_INPUT_INVALID',
      `SPEECH_TRANSCRIBE_V1 task must be "transcribe" or "translate", got ${JSON.stringify(task)}`,
    );
  }
  return task;
}

/**
 * Builds an ADR-0047 `SPEECH_TRANSCRIBE_V1` (deterministic greedy ASR) `TaskOrder.input` containing
 * ONLY the 4 exact keys matching `imgvid-check/ivc_audio/transcribe.py`:
 * `{"audio_sha256": "<64-lower-hex>", "language": "<registered-lang>", "task": "transcribe" | "translate", "temperature_milli": 0}`.
 * Strictly forbids `"audio_cas"`, `"track"`, inline audio blobs, and `language: "auto"`.
 */
export function buildSpeechTranscribeCasOrderInput(
  request: SpeechTranscribeCasOrderInputRequest & Record<string, unknown>,
): EncodedCasOrderInput<SpeechTranscribeCasOrderInput> {
  for (const forbidden of ['audio', 'audioBase64', 'audio_base64', 'pcm', 'wav']) {
    if (forbidden in request && request[forbidden] !== undefined) {
      throw new TrueOpenError(
        'SDK_LOCAL',
        'SDK_LOCAL_INLINE_MEDIA_FORBIDDEN',
        `ADR-0047 forbids inline audio field ${forbidden} in SPEECH_TRANSCRIBE_V1 orders; use audioSha256`,
      );
    }
  }
  for (const disallowedKey of ['audio_cas', 'track', 'prompt']) {
    if (disallowedKey in request && request[disallowedKey] !== undefined) {
      throw new TrueOpenError(
        'SDK_LOCAL',
        'SDK_LOCAL_SPEECH_INPUT_INVALID',
        `SPEECH_TRANSCRIBE_V1 forbids ${JSON.stringify(disallowedKey)} in TaskOrder.input`,
      );
    }
  }

  let cas: MediaCasDescriptor | undefined;
  if (request.audioCas !== undefined) {
    cas = typeof request.audioCas === 'string' ? parseMediaCasUri(request.audioCas) : parseMediaCasUri(request.audioCas.uri);
    if (cas.kind !== 'audio-in') {
      throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_CAS_URI_INVALID', `SPEECH_TRANSCRIBE_V1 requires cas/audio-in/<sha256>, got ${cas.kind}`);
    }
  }
  let shaHex: string;
  if (request.audioSha256 !== undefined) {
    shaHex = normalizeSha256Hex32(request.audioSha256, 'audioSha256');
    if (cas !== undefined && cas.sha256Hex !== shaHex) {
      throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_CAS_HASH_MISMATCH', 'audioSha256 does not match audioCas');
    }
  } else if (cas !== undefined) {
    shaHex = cas.sha256Hex;
  } else {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_CAS_HASH_INVALID', 'SPEECH_TRANSCRIBE_V1 requires audioSha256 or audioCas');
  }

  const language = validateSpeechTranscribeLanguage(request.language);
  const task = validateSpeechTranscribeTask(request.task ?? 'transcribe');
  const tempMilli = request.temperatureMilli ?? 0;
  if (typeof tempMilli !== 'number' || !Number.isInteger(tempMilli) || tempMilli !== 0 || Object.is(tempMilli, -0)) {
    throw new TrueOpenError(
      'SDK_LOCAL',
      'SDK_LOCAL_SPEECH_INPUT_INVALID',
      'SPEECH_TRANSCRIBE_V1 deterministic greedy ASR requires temperatureMilli === 0',
    );
  }

  const resolvedCas = cas ?? buildMediaCasDescriptor({ kind: 'audio-in', sha256: shaHex });
  const input: SpeechTranscribeCasOrderInput = {
    audioSha256: shaHex,
    task,
    language,
    temperatureMilli: 0,
  };
  // Canonical compact JSON with ONLY the 4 exact lexicographically sorted keys:
  // {"audio_sha256","language","task","temperature_milli":0}
  const json =
    `{"audio_sha256":${JSON.stringify(shaHex)},` +
    `"language":${JSON.stringify(language)},` +
    `"task":${JSON.stringify(task)},` +
    `"temperature_milli":0}`;
  const payload = enc.encode(json);
  const inputHash = sha256(payload);
  return {
    input,
    json,
    payload,
    inputHash,
    inputHashHex: bytesToLowerHex(inputHash),
    cas: resolvedCas,
  };
}

/**
 * Parses and validates an ADR-0047 `SPEECH_TRANSCRIBE_V1` order input payload,
 * strictly requiring ONLY the 4 exact keys `{"audio_sha256", "task", "language", "temperature_milli": 0}`
 * and rejecting `"audio_cas"`, `"track"`, inline audio blobs, or `language: "auto"`.
 */
export function parseSpeechTranscribeCasOrderInput(bytesOrJson: Uint8Array | string): SpeechTranscribeCasOrderInput {
  let text: string;
  try {
    text = typeof bytesOrJson === 'string' ? bytesOrJson : utf8Strict.decode(bytesOrJson);
  } catch (cause) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SPEECH_INPUT_INVALID', 'invalid UTF-8 in speech transcribe CAS order', { cause });
  }
  const rec = parseStrictUniqueJsonObject(text, 'speech transcribe CAS order');
  for (const forbidden of ['audio', 'audioBase64', 'audio_base64', 'pcm', 'wav']) {
    if (forbidden in rec) {
      throw new TrueOpenError(
        'SDK_LOCAL',
        'SDK_LOCAL_INLINE_MEDIA_FORBIDDEN',
        `ADR-0047 forbids inline audio field ${forbidden} in SPEECH_TRANSCRIBE_V1 orders`,
      );
    }
  }

  const allowedKeys = new Set(['audio_sha256', 'language', 'task', 'temperature_milli']);
  const keys = Object.keys(rec);
  for (const k of keys) {
    if (!allowedKeys.has(k)) {
      throw new TrueOpenError(
        'SDK_LOCAL',
        'SDK_LOCAL_SPEECH_INPUT_INVALID',
        `unknown key ${JSON.stringify(k)} in speech transcribe CAS order`,
      );
    }
  }
  if (keys.length !== 4) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SPEECH_INPUT_INVALID', 'missing required key in speech transcribe CAS order');
  }
  if (typeof rec['audio_sha256'] !== 'string' || !/^[0-9a-f]{64}$/.test(rec['audio_sha256'])) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_CAS_HASH_INVALID', 'audio_sha256 must be 64 lowercase hex chars');
  }
  const task = validateSpeechTranscribeTask(rec['task']);
  const language = validateSpeechTranscribeLanguage(rec['language']);
  const temp = rec['temperature_milli'];
  if (typeof temp !== 'number' || !Number.isInteger(temp) || temp !== 0 || Object.is(temp, -0)) {
    throw new TrueOpenError(
      'SDK_LOCAL',
      'SDK_LOCAL_SPEECH_INPUT_INVALID',
      'temperature_milli must be integer 0 in SPEECH_TRANSCRIBE_V1',
    );
  }
  // Reject non-integer decimal literal `"temperature_milli": 0.0` or `"-0"` in raw JSON text.
  if (/"temperature_milli"\s*:\s*(?:-0|0\.[0-9]|0[eE])/.test(text)) {
    throw new TrueOpenError(
      'SDK_LOCAL',
      'SDK_LOCAL_SPEECH_INPUT_INVALID',
      'temperature_milli must be canonical integer 0',
    );
  }

  return {
    audioSha256: rec['audio_sha256'],
    task,
    language,
    temperatureMilli: 0,
  };
}

// ============================================================================
// Unified TVP1 Private MediaCAS Envelope & TRUEOPEN_CAS_AUTH_V1 Header Signer
// (100% byte-for-byte parity with Go wire/dispatch/adr0047.go)
// ============================================================================

/** Canonical 4-byte MediaCAS private envelope magic (`"TVP1"`). */
export const TVP1_ENVELOPE_MAGIC = 'TVP1' as const;
const TVP1_MAGIC_BYTES = enc.encode(TVP1_ENVELOPE_MAGIC);
const TVP1_NONCE_BYTES = 12;
const TVP1_TAG_BYTES = 16;
const TVP1_HEADER_BYTES = 4 + 1 + TVP1_NONCE_BYTES; // 17 bytes

/** TVP1 AEAD algorithm identifier `1 = ChaCha20-Poly1305` (matching Go `dispatch.TVP1AlgChaCha20Poly1305`). */
export const TVP1_ALG_CHACHA20_POLY1305 = 1 as const;
/** TVP1 AEAD algorithm identifier `2 = AES-256-GCM` (matching Go `dispatch.TVP1AlgAES256GCM`). */
export const TVP1_ALG_AES_256_GCM = 2 as const;

export const TVP1_ALG = {
  CHACHA20_POLY1305: TVP1_ALG_CHACHA20_POLY1305,
  AES_256_GCM: TVP1_ALG_AES_256_GCM,
} as const;

export type TVP1Algorithm = (typeof TVP1_ALG)[keyof typeof TVP1_ALG];

/**
 * Returns the canonical AEAD Associated Data for `TVP1` private MediaCAS envelopes,
 * matching Go `dispatch.CanonicalTVP1AAD(kind, plainSHA256)` byte-for-byte:
 * `"TRUEOPEN_CAS_V1:<kind>:<64-lower-hex-plaintext-sha256>"`.
 */
export function canonicalTVP1AAD(kind: MediaCasKind | string, plainSha256: Uint8Array | string): Uint8Array {
  const normalizedKind = kind.trim().toLowerCase();
  if (normalizedKind.length === 0) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_CAS_URI_INVALID', 'TVP1 CAS kind must be non-empty');
  }
  const shaHex = normalizeSha256Hex32(plainSha256, 'plainSha256');
  return enc.encode(`TRUEOPEN_CAS_V1:${normalizedKind}:${shaHex}`);
}

export interface SealedTVP1Envelope {
  /** `"TVP1" (4B) || alg (1B) || nonce (12B) || ciphertext_with_16B_tag`. */
  readonly envelope: Uint8Array;
  readonly alg: TVP1Algorithm;
  readonly nonce: Uint8Array;
  readonly plainSha256: Uint8Array;
  readonly plainSha256Hex: string;
}

/**
 * Encrypts plaintext into the canonical cross-language `TVP1` envelope matching Go `dispatch.SealTVP1Envelope`:
 * `"TVP1" (4B) || alg (1=ChaCha20-Poly1305, 2=AES-256-GCM) || nonce (12B) || ct_with_16B_tag`,
 * with `AAD = "TRUEOPEN_CAS_V1:" + kind + ":" + sha256_lower_hex`.
 */
export function sealTVP1Envelope(params: {
  readonly key: Uint8Array;
  readonly kind: MediaCasKind | string;
  readonly plaintext: Uint8Array;
  readonly alg?: TVP1Algorithm;
  readonly nonce?: Uint8Array;
}): SealedTVP1Envelope {
  if (!(params.key instanceof Uint8Array) || params.key.length !== 32) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_CAS_ENVELOPE_INVALID', `TVP1 key must be 32 bytes, got ${params.key?.length ?? 0}`);
  }
  if (!(params.plaintext instanceof Uint8Array)) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_CAS_ENVELOPE_INVALID', 'TVP1 plaintext must be a Uint8Array');
  }
  const alg: TVP1Algorithm = params.alg ?? TVP1_ALG_CHACHA20_POLY1305;
  if (alg !== TVP1_ALG_CHACHA20_POLY1305 && alg !== TVP1_ALG_AES_256_GCM) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_CAS_ENVELOPE_INVALID', `unsupported TVP1 algorithm ${String(alg)}`);
  }
  const nonce = params.nonce !== undefined ? new Uint8Array(params.nonce) : randomBytes(TVP1_NONCE_BYTES);
  if (nonce.length !== TVP1_NONCE_BYTES) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_CAS_ENVELOPE_INVALID', `TVP1 nonce must be 12 bytes, got ${nonce.length}`);
  }

  const plainSha256 = sha256(params.plaintext);
  const plainSha256Hex = bytesToLowerHex(plainSha256);
  const aad = canonicalTVP1AAD(params.kind, plainSha256Hex);

  let ctPart1: Buffer;
  let ctPart2: Buffer;
  let tag: Buffer;
  if (alg === TVP1_ALG_CHACHA20_POLY1305) {
    const cipher = createCipheriv('chacha20-poly1305', params.key, nonce, { authTagLength: TVP1_TAG_BYTES });
    cipher.setAAD(aad, { plaintextLength: params.plaintext.length });
    ctPart1 = cipher.update(params.plaintext);
    ctPart2 = cipher.final();
    tag = cipher.getAuthTag();
  } else {
    const cipher = createCipheriv('aes-256-gcm', params.key, nonce, { authTagLength: TVP1_TAG_BYTES });
    cipher.setAAD(aad);
    ctPart1 = cipher.update(params.plaintext);
    ctPart2 = cipher.final();
    tag = cipher.getAuthTag();
  }

  const envelope = new Uint8Array(TVP1_HEADER_BYTES + ctPart1.length + ctPart2.length + tag.length);
  envelope.set(TVP1_MAGIC_BYTES, 0);
  envelope[4] = alg;
  envelope.set(nonce, 5);
  let offset = TVP1_HEADER_BYTES;
  envelope.set(ctPart1, offset);
  offset += ctPart1.length;
  envelope.set(ctPart2, offset);
  offset += ctPart2.length;
  envelope.set(tag, offset);

  return {
    envelope,
    alg,
    nonce,
    plainSha256,
    plainSha256Hex,
  };
}

/**
 * Decrypts and authenticates a canonical `TVP1` private MediaCAS envelope and verifies
 * `SHA-256(plaintext) == expectedPlainSha256`, matching Go `dispatch.OpenTVP1Envelope`.
 */
export function openTVP1Envelope(params: {
  readonly key: Uint8Array;
  readonly kind: MediaCasKind | string;
  readonly expectedPlainSha256: Uint8Array | string;
  readonly envelope: Uint8Array;
}): Uint8Array {
  if (!(params.key instanceof Uint8Array) || params.key.length !== 32) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_CAS_ENVELOPE_INVALID', `TVP1 key must be 32 bytes, got ${params.key?.length ?? 0}`);
  }
  if (
    !(params.envelope instanceof Uint8Array) ||
    params.envelope.length < TVP1_HEADER_BYTES + TVP1_TAG_BYTES ||
    params.envelope[0] !== 0x54 ||
    params.envelope[1] !== 0x56 ||
    params.envelope[2] !== 0x50 ||
    params.envelope[3] !== 0x31
  ) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_CAS_ENVELOPE_INVALID', 'invalid TVP1 envelope header');
  }
  const alg = params.envelope[4]!;
  const nonce = params.envelope.subarray(5, TVP1_HEADER_BYTES);
  const ctWithTag = params.envelope.subarray(TVP1_HEADER_BYTES);
  const ciphertext = ctWithTag.subarray(0, ctWithTag.length - TVP1_TAG_BYTES);
  const tag = ctWithTag.subarray(ctWithTag.length - TVP1_TAG_BYTES);

  const expectedHex = normalizeSha256Hex32(params.expectedPlainSha256, 'expectedPlainSha256');
  const aad = canonicalTVP1AAD(params.kind, expectedHex);

  let pt1: Buffer;
  let pt2: Buffer;
  try {
    if (alg === TVP1_ALG_CHACHA20_POLY1305) {
      const decipher = createDecipheriv('chacha20-poly1305', params.key, nonce, { authTagLength: TVP1_TAG_BYTES });
      decipher.setAAD(aad, { plaintextLength: ciphertext.length });
      decipher.setAuthTag(tag);
      pt1 = decipher.update(ciphertext);
      pt2 = decipher.final();
    } else if (alg === TVP1_ALG_AES_256_GCM) {
      const decipher = createDecipheriv('aes-256-gcm', params.key, nonce, { authTagLength: TVP1_TAG_BYTES });
      decipher.setAAD(aad);
      decipher.setAuthTag(tag);
      pt1 = decipher.update(ciphertext);
      pt2 = decipher.final();
    } else {
      throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_CAS_ENVELOPE_INVALID', `unsupported TVP1 algorithm ${alg}`);
    }
  } catch (cause) {
    if (cause instanceof TrueOpenError) throw cause;
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_CAS_ENVELOPE_AUTH_FAILED', 'TVP1 AEAD authentication failed', { cause });
  }

  const plaintext = new Uint8Array(pt1.length + pt2.length);
  plaintext.set(pt1, 0);
  plaintext.set(pt2, pt1.length);

  const actualHex = bytesToLowerHex(sha256(plaintext));
  if (actualHex !== expectedHex) {
    throw new TrueOpenError(
      'SDK_LOCAL',
      'SDK_LOCAL_CAS_HASH_MISMATCH',
      `TVP1 decrypted plaintext SHA-256 ${actualHex} does not match expected ${expectedHex}`,
    );
  }
  return plaintext;
}

/** Domain separator matching Go `dispatch.DomainCASParticipantAuthV1`. */
export const DOMAIN_CAS_PARTICIPANT_AUTH_V1 = 'TRUEOPEN_CAS_AUTH_V1' as const;

/** Authorized participant roles matching Go `dispatch.CASRoleWinnerWorker` and `dispatch.CASRolePanelVerifier`. */
export const CAS_PARTICIPANT_ROLE = {
  WINNER_WORKER: 'winner_worker',
  PANEL_VERIFIER: 'panel_verifier',
} as const;

export type CasParticipantRole = (typeof CAS_PARTICIPANT_ROLE)[keyof typeof CAS_PARTICIPANT_ROLE];

/** Canonical HTTP header names matching Go `dispatch.HeaderCAS*`. */
export const CAS_AUTH_HEADERS = {
  PUBKEY: 'X-TrueOpen-Cas-Pubkey',
  TASK_ID: 'X-TrueOpen-Cas-Task-Id',
  ROLE: 'X-TrueOpen-Cas-Role',
  TIMESTAMP: 'X-TrueOpen-Cas-Timestamp',
  SIGNATURE: 'X-TrueOpen-Cas-Signature',
} as const;

export interface CasParticipantAuthInput {
  readonly kind: MediaCasKind | string;
  readonly objectPlainSha256: Uint8Array | string;
  readonly taskId: Uint8Array | string;
  readonly role: CasParticipantRole;
  readonly unixSec: bigint | number;
}

export interface SignedCasParticipantAuthHeaders {
  readonly digest: Uint8Array;
  readonly signature: Uint8Array;
  readonly pubKeyCompressed: Uint8Array;
  readonly unixSec: bigint;
  readonly headers: {
    readonly 'X-TrueOpen-Cas-Pubkey': string;
    readonly 'X-TrueOpen-Cas-Task-Id': string;
    readonly 'X-TrueOpen-Cas-Role': CasParticipantRole;
    readonly 'X-TrueOpen-Cas-Timestamp': string;
    readonly 'X-TrueOpen-Cas-Signature': string;
  };
}

function normalizeUnixSec(value: bigint | number): bigint {
  let v: bigint;
  if (typeof value === 'bigint') {
    v = value;
  } else if (typeof value === 'number' && Number.isInteger(value) && value >= 0) {
    v = BigInt(value);
  } else {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_CAS_AUTH_INVALID', 'unixSec must be a non-negative integer');
  }
  if (v < 0n || v > MAX_UINT64) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_CAS_AUTH_INVALID', 'unixSec is outside uint64 range');
  }
  return v;
}

function validateCasParticipantRole(role: string): CasParticipantRole {
  const trimmed = role.trim();
  if (trimmed !== CAS_PARTICIPANT_ROLE.WINNER_WORKER && trimmed !== CAS_PARTICIPANT_ROLE.PANEL_VERIFIER) {
    throw new TrueOpenError(
      'SDK_LOCAL',
      'SDK_LOCAL_CAS_AUTH_INVALID',
      `invalid CAS participant role ${JSON.stringify(role)} (expected "winner_worker" or "panel_verifier")`,
    );
  }
  return trimmed;
}

/**
 * Computes the 32-byte `TRUEOPEN_CAS_AUTH_V1` signing digest matching Go
 * `dispatch.CASParticipantAuthDigest(kind, objectPlainSHA256, taskID, role, unixSec)` byte-for-byte.
 */
export function casParticipantAuthDigest(input: {
  readonly kind: MediaCasKind | string;
  readonly objectPlainSha256: Uint8Array | string;
  readonly taskId: Uint8Array | string;
  readonly role: CasParticipantRole | string;
  readonly unixSec: bigint | number;
}): Uint8Array {
  const normalizedKind = input.kind.trim().toLowerCase();
  if (normalizedKind.length === 0) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_CAS_AUTH_INVALID', 'CAS kind must be non-empty');
  }
  const plainSha32 = normalizeHash32Bytes(input.objectPlainSha256, 'objectPlainSha256');
  const taskId32 = normalizeHash32Bytes(input.taskId, 'taskId');
  const roleTrimmed = input.role.trim();
  const unixSec = normalizeUnixSec(input.unixSec);
  return canonicalHashBytes(
    enc.encode(DOMAIN_CAS_PARTICIPANT_AUTH_V1),
    enc.encode(normalizedKind),
    plainSha32,
    taskId32,
    enc.encode(roleTrimmed),
    uint64BE(unixSec),
  );
}

/**
 * Synchronously signs a `TRUEOPEN_CAS_AUTH_V1` participant authorization and constructs
 * the 5 canonical `X-TrueOpen-Cas-*` HTTP headers using a 32-byte `secp256k1` private key.
 */
export function buildCasParticipantAuthHeadersSync(
  input: CasParticipantAuthInput,
  privKey32: Uint8Array,
): SignedCasParticipantAuthHeaders {
  const role = validateCasParticipantRole(input.role);
  const unixSec = normalizeUnixSec(input.unixSec);
  const taskId32 = normalizeHash32Bytes(input.taskId, 'taskId');
  const digest = casParticipantAuthDigest({ ...input, role, unixSec });
  const signature = signSecp256k1DigestCompact64(digest, privKey32);
  const pubKeyCompressed = secp256k1.getPublicKey(privKey32, true);
  return {
    digest,
    signature,
    pubKeyCompressed,
    unixSec,
    headers: {
      'X-TrueOpen-Cas-Pubkey': bytesToLowerHex(pubKeyCompressed),
      'X-TrueOpen-Cas-Task-Id': bytesToLowerHex(taskId32),
      'X-TrueOpen-Cas-Role': role,
      'X-TrueOpen-Cas-Timestamp': unixSec.toString(),
      'X-TrueOpen-Cas-Signature': bytesToLowerHex(signature),
    },
  };
}

/**
 * Signs a `TRUEOPEN_CAS_AUTH_V1` participant authorization and constructs the 5 canonical
 * `X-TrueOpen-Cas-*` HTTP headers using either a 32-byte private key or an async `Secp256k1DigestSigner`.
 */
export async function buildCasParticipantAuthHeaders(
  input: CasParticipantAuthInput,
  signerOrPrivKey:
    | Uint8Array
    | {
        readonly signer: Secp256k1DigestSigner;
        readonly pubKeyCompressed: Uint8Array;
      },
): Promise<SignedCasParticipantAuthHeaders> {
  if (signerOrPrivKey instanceof Uint8Array) {
    return buildCasParticipantAuthHeadersSync(input, signerOrPrivKey);
  }
  const role = validateCasParticipantRole(input.role);
  const unixSec = normalizeUnixSec(input.unixSec);
  const taskId32 = normalizeHash32Bytes(input.taskId, 'taskId');
  const pub = signerOrPrivKey.pubKeyCompressed;
  if (!(pub instanceof Uint8Array) || pub.length !== 33 || (pub[0] !== 0x02 && pub[0] !== 0x03)) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_CAS_AUTH_INVALID', 'pubKeyCompressed must be a 33-byte compressed secp256k1 public key');
  }
  const digest = casParticipantAuthDigest({ ...input, role, unixSec });
  const rawSig = await signerOrPrivKey.signer(digest);
  const signature = rawSig.length === 65 ? rawSig.subarray(0, 64) : new Uint8Array(rawSig);
  if (signature.length !== 64 || !verifySecp256k1DigestCompact64(digest, signature, pub)) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_CAS_AUTH_INVALID', 'signer produced an invalid 64B low-S secp256k1 CAS auth signature');
  }
  return {
    digest,
    signature,
    pubKeyCompressed: new Uint8Array(pub),
    unixSec,
    headers: {
      'X-TrueOpen-Cas-Pubkey': bytesToLowerHex(pub),
      'X-TrueOpen-Cas-Task-Id': bytesToLowerHex(taskId32),
      'X-TrueOpen-Cas-Role': role,
      'X-TrueOpen-Cas-Timestamp': unixSec.toString(),
      'X-TrueOpen-Cas-Signature': bytesToLowerHex(signature),
    },
  };
}

/**
 * Verifies a 64-byte compact low-S `TRUEOPEN_CAS_AUTH_V1` signature against a 33-byte compressed
 * `secp256k1` public key, matching Go `dispatch.VerifyCASParticipantAuth`.
 */
export function verifyCasParticipantAuth(params: {
  readonly pubKeyCompressed: Uint8Array | string;
  readonly kind: MediaCasKind | string;
  readonly objectPlainSha256: Uint8Array | string;
  readonly taskId: Uint8Array | string;
  readonly role: string;
  readonly unixSec: bigint | number;
  readonly signature: Uint8Array | string;
}): boolean {
  try {
    const role = validateCasParticipantRole(params.role);
    const pub =
      params.pubKeyCompressed instanceof Uint8Array
        ? params.pubKeyCompressed
        : (() => {
            const clean = params.pubKeyCompressed.startsWith('0x') ? params.pubKeyCompressed.slice(2) : params.pubKeyCompressed;
            return /^[0-9a-fA-F]{66}$/.test(clean) ? hexToBytes(clean) : new Uint8Array(0);
          })();
    const sig =
      params.signature instanceof Uint8Array
        ? params.signature
        : (() => {
            const clean = params.signature.startsWith('0x') ? params.signature.slice(2) : params.signature;
            return /^[0-9a-fA-F]{128}$/.test(clean) ? hexToBytes(clean) : new Uint8Array(0);
          })();
    const digest = casParticipantAuthDigest({
      kind: params.kind,
      objectPlainSha256: params.objectPlainSha256,
      taskId: params.taskId,
      role,
      unixSec: params.unixSec,
    });
    return verifySecp256k1DigestCompact64(digest, sig, pub);
  } catch {
    return false;
  }
}

export interface MultimodalCasOrderInput {
  readonly track: ADR0047TrackId;
  readonly quantSphere?: ADR0047QuantSphere;
  readonly prompt: string;
  readonly mediaRefs: readonly MediaCasDescriptor[];
  readonly seed?: bigint;
}

/**
 * Builds a canonical multimodal CAS order input for `slp9-vl`, `slp9-enc`, or `ivc4`
 * referencing content-addressed Media CAS URIs (`cas/image/...`, `cas/video/...`, `cas/ref/...`, `cas/lora/...`).
 */
export function buildMultimodalCasOrderInput(params: {
  readonly track: ADR0047TrackId;
  readonly quantSphere?: ADR0047QuantSphere;
  readonly prompt: string;
  readonly mediaRefs: readonly (MediaCasDescriptor | string)[];
  readonly seed?: bigint | number;
}): EncodedCasOrderInput<MultimodalCasOrderInput> {
  if (!isADR0047TrackId(params.track)) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_TRACK_UNSUPPORTED', `unsupported ADR-0047 track ${String(params.track)}`);
  }
  if (params.quantSphere !== undefined && !isADR0047QuantSphere(params.quantSphere)) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_QUANT_UNSUPPORTED', `unsupported quantization sphere ${String(params.quantSphere)}`);
  }
  validateSafeProse('prompt', params.prompt);
  const refs = params.mediaRefs.map((r) => (typeof r === 'string' ? parseMediaCasUri(r) : parseMediaCasUri(r.uri)));
  const seed = params.seed !== undefined ? normalizeSeed63(params.seed) : undefined;

  const input: MultimodalCasOrderInput = {
    track: params.track,
    ...(params.quantSphere !== undefined ? { quantSphere: params.quantSphere } : {}),
    prompt: params.prompt,
    mediaRefs: refs,
    ...(seed !== undefined ? { seed } : {}),
  };
  const parts = [
    `"media_cas_refs":[${refs.map((r) => JSON.stringify(r.uri)).join(',')}]`,
    `"prompt":${JSON.stringify(params.prompt)}`,
  ];
  if (params.quantSphere !== undefined) parts.push(`"quant_sphere":${JSON.stringify(params.quantSphere)}`);
  if (seed !== undefined) parts.push(`"seed":"${seed}"`);
  parts.push(`"track":${JSON.stringify(params.track)}`);
  const json = `{${parts.join(',')}}`;
  const payload = enc.encode(json);
  const inputHash = sha256(payload);
  return {
    input,
    json,
    payload,
    inputHash,
    inputHashHex: bytesToLowerHex(inputHash),
  };
}

export interface AuthorizeOnChainCasParticipantParams {
  readonly taskId: string;
  readonly role: CasParticipantRole;
  readonly signerPubkeyHex: string;
  /** gRPC-gateway REST JSON reader (`GET <path>` -> parsed JSON object, or `null`/`undefined` on 404). */
  readonly getJson: (path: string) => Promise<unknown>;
  /** Optional Bech32 account prefix (defaults to `'trueopen'`). */
  readonly bech32Prefix?: string;
}

function asRec(v: unknown): Record<string, unknown> | undefined {
  return typeof v === 'object' && v !== null && !Array.isArray(v) ? (v as Record<string, unknown>) : undefined;
}

function parseU64OrZero(v: unknown): bigint {
  if (typeof v === 'bigint') return v >= 0n ? v : 0n;
  if (typeof v === 'number' && Number.isSafeInteger(v) && v >= 0) return BigInt(v);
  if (typeof v === 'string' && /^[0-9]+$/.test(v)) return BigInt(v);
  return 0n;
}

function decodeCompressedPubkeyHex(raw: unknown): string | undefined {
  if (raw instanceof Uint8Array) {
    return raw.length === 33 && (raw[0] === 0x02 || raw[0] === 0x03) ? bytesToLowerHex(raw) : undefined;
  }
  if (typeof raw !== 'string' || raw.trim() === '') return undefined;
  const trimmed = raw.trim();
  const noPrefix = trimmed.startsWith('0x') || trimmed.startsWith('0X') ? trimmed.slice(2) : trimmed;
  if (/^(?:02|03)[0-9a-fA-F]{64}$/.test(noPrefix)) {
    return noPrefix.toLowerCase();
  }
  try {
    const bytes = base64ToBytes(trimmed);
    if (bytes.length === 33 && (bytes[0] === 0x02 || bytes[0] === 0x03)) {
      return bytesToLowerHex(bytes);
    }
  } catch {
    // ignore malformed base64
  }
  return undefined;
}

/**
 * Authorizes an ADR-0047 `TRUEOPEN_CAS_AUTH_V1` task participant (`winner_worker` or `panel_verifier`)
 * against L5 chain state (`task/{id}`, `infer_receipt`, `anchor_audit`, and `hub/v1/current_service_key`),
 * mirroring `nexus/internal/app/lorastore.go` (`authorizeCASPubKey`).
 */
export async function authorizeOnChainCasParticipant(params: AuthorizeOnChainCasParticipantParams): Promise<boolean> {
  if (params.role !== CAS_PARTICIPANT_ROLE.WINNER_WORKER && params.role !== CAS_PARTICIPANT_ROLE.PANEL_VERIFIER) {
    return false;
  }
  const cleanTaskHex = params.taskId.trim().toLowerCase().replace(/^0x/, '');
  if (!/^[0-9a-f]{64}$/.test(cleanTaskHex)) return false;
  const chainTaskId = `0x${cleanTaskHex}`;

  const cleanPubHex = params.signerPubkeyHex.trim().toLowerCase().replace(/^0x/, '');
  if (!/^(?:02|03)[0-9a-f]{64}$/.test(cleanPubHex)) return false;

  const prefix = params.bech32Prefix?.trim() || 'trueopen';
  let derivedAddr = '';
  try {
    derivedAddr = ethSecp256k1Address(hexToBytes(cleanPubHex), prefix);
  } catch {
    return false;
  }

  const candidates: string[] = [];
  const addCandidate = (op: unknown): void => {
    if (typeof op !== 'string') return;
    const cleanOp = op.trim();
    if (cleanOp !== '' && !candidates.includes(cleanOp)) candidates.push(cleanOp);
  };

  const taskBody = asRec(await params.getJson(`/TrueOpen/task/v1/task/${encodeURIComponent(chainTaskId)}`).catch(() => null));
  const taskView = asRec(taskBody?.['task']);
  if (taskView !== undefined) {
    if (asRec(taskView['terminal']) !== undefined) {
      return false;
    }
    const active = asRec(taskView['active']);
    if (active !== undefined) {
      const core = asRec(active['core']);
      if (core !== undefined) {
        const phase = String(core['task_phase'] ?? core['taskPhase'] ?? '').toUpperCase();
        const finality = String(core['finality_status'] ?? core['finalityStatus'] ?? '').toUpperCase();
        if (phase.endsWith('FAILED') || finality.endsWith('FINAL')) {
          return false;
        }
      }
      if (params.role === CAS_PARTICIPANT_ROLE.WINNER_WORKER) {
        const assignment = asRec(active['assignment']);
        addCandidate(assignment?.['winner_worker'] ?? assignment?.['winnerWorker']);
      } else {
        for (const vaKey of [
          'round1_verifier_assignment',
          'round1VerifierAssignment',
          'round2_verifier_assignment',
          'round2VerifierAssignment',
        ]) {
          const va = asRec(active[vaKey]);
          const svs = va?.['selected_verifiers'] ?? va?.['selectedVerifiers'];
          if (Array.isArray(svs)) {
            for (const sv of svs) {
              if (typeof sv === 'string') addCandidate(sv);
              else addCandidate(asRec(sv)?.['operator_address'] ?? asRec(sv)?.['operatorAddress']);
            }
          }
        }
      }
    }
  }

  if (params.role === CAS_PARTICIPANT_ROLE.WINNER_WORKER && candidates.length === 0) {
    const receiptBody = asRec(
      await params.getJson(`/TrueOpen/task/v1/task/${encodeURIComponent(chainTaskId)}/infer_receipt`).catch(() => null),
    );
    const receipt = asRec(receiptBody?.['receipt']);
    addCandidate(receipt?.['winner_worker'] ?? receipt?.['winnerWorker']);
  }

  if (params.role === CAS_PARTICIPANT_ROLE.PANEL_VERIFIER) {
    const auditBody = asRec(
      await params.getJson(`/TrueOpen/task/v1/task/${encodeURIComponent(chainTaskId)}/anchor_audit`).catch(() => null),
    );
    const audit = asRec(auditBody?.['audit']);
    if (audit !== undefined) {
      const finalHeight = parseU64OrZero(audit['final_height'] ?? audit['finalHeight']);
      const resultHeight = parseU64OrZero(audit['result_height'] ?? audit['resultHeight']);
      const rounds = audit['panel_rounds'] ?? audit['panelRounds'];
      if (finalHeight === 0n && Array.isArray(rounds)) {
        for (const rRaw of rounds) {
          const round = asRec(rRaw);
          if (!round) continue;
          const assignH = parseU64OrZero(round['assignment_height'] ?? round['assignmentHeight']);
          const closedH = parseU64OrZero(round['closed_height'] ?? round['closedHeight']);
          const members = round['members'];
          if (assignH > 0n && closedH === 0n && Array.isArray(members)) {
            for (const m of members) addCandidate(m);
          }
        }
      }
      const selected = audit['selected_verifiers'] ?? audit['selectedVerifiers'];
      if (resultHeight === 0n && Array.isArray(selected)) {
        for (const v of selected) addCandidate(v);
      }
    }
  }

  if (candidates.length === 0) return false;
  if (derivedAddr !== '' && candidates.includes(derivedAddr)) return true;

  for (const op of candidates) {
    const skBody = asRec(
      await params
        .getJson(`/TrueOpen/hub/v1/current_service_key/PARTICIPANT_TYPE_CORTEX/${encodeURIComponent(op)}`)
        .catch(() => null),
    );
    const binding = asRec(skBody?.['binding']);
    if (!binding) continue;
    const statusKey = Object.keys(binding).find((k) => k.endsWith('service_key_status') || k.endsWith('ServiceKeyStatus') || k === 'status');
    const statusVal = statusKey !== undefined ? String(binding[statusKey] ?? '').toUpperCase() : '';
    const revokedHeight = parseU64OrZero(binding['revoked_height'] ?? binding['revokedHeight']);
    if (statusVal.endsWith('REVOKED') || revokedHeight > 0n) continue;

    const boundPubHex = decodeCompressedPubkeyHex(
      binding['service_pubkey'] ?? binding['servicePubkey'] ?? binding['servicePubKey'],
    );
    if (boundPubHex === cleanPubHex) return true;

    const svcAddr = binding['service_address'] ?? binding['serviceAddress'];
    if (typeof svcAddr === 'string' && derivedAddr !== '' && svcAddr.trim() === derivedAddr) {
      return true;
    }
  }

  return false;
}
