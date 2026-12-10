import { sha256 } from '../codec/hash';
import { TrueOpenError } from '../errors/errors';
import { isWellFormedUtf16 } from '../imgvid/request';
import type { SpeechVoicePrompt } from '../imgvid/speech-qwen';

const enc = new TextEncoder();
const utf8Strict = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const SEED_LIMIT = 1n << 63n;
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/;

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
        `ADR-0047 forbids inline plaintext ${key} in Qwen3-TTS clone orders; pass 32-byte hex voice_prompt_sha256 + CAS descriptor instead`,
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
  /** `cas/voice/<sha256>` descriptor or URI string (optional if `voicePromptSha256` is given). */
  readonly voicePromptCas?: MediaCasDescriptor | string;
  /** Seed in `[0, 2^63)`. */
  readonly seed: bigint | number;
}

export interface QwenCloneCasOrderInput {
  readonly text: string;
  readonly language: string;
  /** 32-byte lowercase 64-hex SHA-256 of the off-chain CAS voice prompt. */
  readonly voicePromptSha256: string;
  /** Canonical `cas/voice/<voicePromptSha256>` descriptor. */
  readonly voicePromptCas: MediaCasDescriptor;
  readonly seed: bigint;
}

export interface EncodedCasOrderInput<T> {
  readonly input: T;
  readonly json: string;
  readonly payload: Uint8Array;
  readonly inputHash: Uint8Array;
  readonly inputHashHex: string;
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
 * Builds an ADR-0047 `Qwen3-TTS` voice-clone order input using `voice_prompt_sha256` + `cas/voice/<sha256>`,
 * STRICTLY forbidding inline plaintext `voice_prompt` (`spk_emb` / `ref_codes`) in the order payload.
 */
export function buildQwenCloneCasOrderInput(
  request: QwenCloneCasOrderInputRequest & Record<string, unknown>,
): EncodedCasOrderInput<QwenCloneCasOrderInput> {
  assertNoInlineVoicePromptFields(request);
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
    voicePromptCas: resolvedCas,
    seed,
  };
  // Canonical compact JSON with lexicographically sorted keys.
  const json =
    `{"language":${JSON.stringify(input.language)},` +
    `"seed":"${input.seed}",` +
    `"text":${JSON.stringify(input.text)},` +
    `"voice_prompt_cas":${JSON.stringify(resolvedCas.uri)},` +
    `"voice_prompt_sha256":${JSON.stringify(shaHex)}}`;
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

/**
 * Parses and validates an ADR-0047 `Qwen3-TTS` clone CAS order input payload,
 * strictly rejecting any payload carrying inline `voice_prompt`, `spk_emb`, or `ref_codes`.
 */
export function parseQwenCloneCasOrderInput(bytesOrJson: Uint8Array | string): QwenCloneCasOrderInput {
  const text = typeof bytesOrJson === 'string' ? bytesOrJson : utf8Strict.decode(bytesOrJson);
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (cause) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SPEECH_INPUT_INVALID', 'invalid Qwen clone CAS order JSON', { cause });
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SPEECH_INPUT_INVALID', 'Qwen clone CAS order input must be a JSON object');
  }
  const rec = parsed as Record<string, unknown>;
  assertNoInlineVoicePromptFields(rec);

  const allowedKeys = new Set(['language', 'seed', 'text', 'voice_prompt_cas', 'voice_prompt_sha256']);
  for (const k of Object.keys(rec)) {
    if (!allowedKeys.has(k)) {
      throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SPEECH_INPUT_INVALID', `unknown key ${JSON.stringify(k)} in Qwen clone CAS order`);
    }
  }
  if (
    typeof rec['text'] !== 'string' ||
    typeof rec['language'] !== 'string' ||
    typeof rec['seed'] !== 'string' ||
    typeof rec['voice_prompt_sha256'] !== 'string' ||
    typeof rec['voice_prompt_cas'] !== 'string'
  ) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SPEECH_INPUT_INVALID', 'missing or non-string required field in Qwen clone CAS order');
  }
  if (!/^(?:0|[1-9][0-9]*)$/.test(rec['seed'])) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SPEECH_INPUT_INVALID', 'seed must be a canonical non-negative decimal string');
  }
  if (!/^[0-9a-f]{64}$/.test(rec['voice_prompt_sha256'])) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_CAS_HASH_INVALID', 'voice_prompt_sha256 must be 64 lowercase hex chars');
  }
  const cas = parseMediaCasUri(rec['voice_prompt_cas']);
  if (cas.kind !== 'voice' || cas.sha256Hex !== rec['voice_prompt_sha256']) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_CAS_HASH_MISMATCH', 'voice_prompt_cas does not match voice_prompt_sha256');
  }
  validateSafeProse('text', rec['text']);
  validateSafeProse('language', rec['language']);
  const seed = normalizeSeed63(BigInt(rec['seed']));
  return {
    text: rec['text'],
    language: rec['language'],
    voicePromptSha256: rec['voice_prompt_sha256'],
    voicePromptCas: cas,
    seed,
  };
}

export interface SpeechTranscribeCasOrderInput {
  readonly track: typeof ADR0047_TRACK.SPEECH_TRANSCRIBE_V1;
  readonly audioCas: MediaCasDescriptor;
  readonly audioSha256: string;
  readonly language?: string;
  readonly prompt?: string;
}

/**
 * Builds an ADR-0047 `SPEECH_TRANSCRIBE_V1` (greedy ASR) order input referencing `cas/audio-in/<sha256>`
 * and forbidding inline base64 audio blobs.
 */
export function buildSpeechTranscribeCasOrderInput(
  request: {
    readonly audioCas?: MediaCasDescriptor | string;
    readonly audioSha256?: Uint8Array | string;
    readonly language?: string;
    readonly prompt?: string;
  } & Record<string, unknown>,
): EncodedCasOrderInput<SpeechTranscribeCasOrderInput> {
  for (const forbidden of ['audio', 'audioBase64', 'audio_base64', 'pcm', 'wav']) {
    if (forbidden in request && request[forbidden] !== undefined) {
      throw new TrueOpenError(
        'SDK_LOCAL',
        'SDK_LOCAL_INLINE_MEDIA_FORBIDDEN',
        `ADR-0047 forbids inline audio field ${forbidden} in SPEECH_TRANSCRIBE_V1 orders; use audioCas / audioSha256`,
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
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_CAS_HASH_INVALID', 'SPEECH_TRANSCRIBE_V1 requires audioCas or audioSha256');
  }
  if (request.language !== undefined) validateSafeProse('language', request.language);
  if (request.prompt !== undefined) validateSafeProse('prompt', request.prompt);

  const resolvedCas = cas ?? buildMediaCasDescriptor({ kind: 'audio-in', sha256: shaHex });
  const input: SpeechTranscribeCasOrderInput = {
    track: ADR0047_TRACK.SPEECH_TRANSCRIBE_V1,
    audioCas: resolvedCas,
    audioSha256: shaHex,
    ...(request.language !== undefined ? { language: request.language } : {}),
    ...(request.prompt !== undefined ? { prompt: request.prompt } : {}),
  };
  const parts = [
    `"audio_cas":${JSON.stringify(resolvedCas.uri)}`,
    `"audio_sha256":${JSON.stringify(shaHex)}`,
  ];
  if (input.language !== undefined) parts.push(`"language":${JSON.stringify(input.language)}`);
  if (input.prompt !== undefined) parts.push(`"prompt":${JSON.stringify(input.prompt)}`);
  parts.push(`"track":${JSON.stringify(ADR0047_TRACK.SPEECH_TRANSCRIBE_V1)}`);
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
