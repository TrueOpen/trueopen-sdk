import { TrueOpenError } from '../errors/errors';
import { imgvidModelGuidanceMilliBounds, isWellFormedUtf16 } from './request';
import type { ImgvidModel } from './request';
import { checkImgvidReferencePng, imgvidAllowsNullNegativePrompt, imgvidBase64, imgvidOrderInputIsP1 } from './reference';
import type { ImgvidOrderInputForm } from './reference';
import { imgvidLoraRejection, imgvidLorasJson, imgvidLorasWellTyped } from './lora';
import type { ImgvidLora, ImgvidLoraRejection } from './lora';

/**
 * The order input of an image/video task (TrueOpen/wire#69, docs/ANCHOR_DIFFUSION_STEP_SAMPLING_V1.md
 * §4.2): one UTF-8 JSON object with exactly four members,
 *
 *   prompt          string, not empty
 *   negative_prompt string, may be empty, never omitted or null
 *   seed            string, a decimal integer in [0, 2^63), digits only, no leading zero but "0"
 *   guidance_milli  integer, guidance x 1000, in (1000, 20000]
 *
 * input_hash is the SHA-256 of the exact bytes. A reader parses them, never re-encodes them, and
 * refuses them for the first rule they break, in the contract's order.
 */

/** What the order's input carries; the rest of the request follows from the chain. */
export interface ImgvidOrderInput {
  readonly prompt: string;
  /**
   * A string; null only for an entry whose order_input takes it ('nullable' or
   * allow_null_negative_prompt, P1), where null runs the registered default negative prompt and ""
   * runs none (the two are different orders).
   */
  readonly negativePrompt: string | null;
  /** In [0, 2^63). */
  readonly seed: bigint;
  /** guidance x 1000, an integer in (1000, 20000] (in the entry's order_input range for a reference model). */
  readonly guidanceMilli: number;
  /** PNG files of the reference images, for an entry with an order_input block (wire ANCHOR_DIFFUSION_REFERENCE_IMAGES_V1). */
  readonly referenceImages?: readonly Uint8Array[];
  /**
   * The LoRAs, in application order (never sorted), for an entry whose order_input has a lora
   * block (wire ANCHOR_DIFFUSION_LORA_V1); absent means none.
   */
  readonly loras?: readonly ImgvidLora[];
  /**
   * The image-to-image strength x 1000, in (0, 1000], for an entry whose order_input has
   * allow_strength_milli (P1) and an input with a reference image; absent: the entry's default.
   */
  readonly strengthMilli?: number;
}

/** The input rules, in the order a reader applies them. */
export type ImgvidOrderInputRejection =
  | 'invalid_utf8'
  | 'not_json'
  | 'not_object'
  | 'duplicate_key'
  | 'unknown_key'
  | 'missing_key'
  | 'wrong_type'
  | 'prompt_empty'
  | 'seed_format'
  | 'seed_range'
  | 'guidance_range'
  | 'negative_prompt_not_empty'
  | 'mask_not_supported'
  | 'strength_milli_requires_reference_image'
  | 'strength_range'
  | 'reference_encoding'
  | 'reference_png'
  | ImgvidLoraRejection;

const SEED_LIMIT = 1n << 63n;
const KEYS = ['prompt', 'negative_prompt', 'seed', 'guidance_milli'] as const;

/**
 * Objects and arrays nest at most this deep; deeper is not_json (the Task Builder's limit, nexus
 * internal/diffusion/input.go maxJSONDepth, and the checker's MAX_JSON_DEPTH).
 */
export const MAX_JSON_DEPTH = 64;

/** Thrown by JsonParser for bytes that are not one RFC 8259 value. */
export class NotJson extends Error {}

const NUMBER = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;

/** A JSON string with escapes decoded; `wellFormed` is false when an escape is an unpaired surrogate. */
export interface JStr {
  readonly kind: 'string';
  readonly text: string;
  readonly wellFormed: boolean;
}
/** A JSON number, kept as its source text. */
export interface JNum {
  readonly kind: 'number';
  readonly text: string;
}
export interface JObj {
  readonly kind: 'object';
  readonly members: readonly (readonly [string, JValue])[];
}
/** `items` holds an array's elements; true, false and null carry none. */
export type JValue = JStr | JNum | JObj | { readonly kind: 'other'; readonly items?: readonly JValue[] };

/**
 * RFC 8259 over a decoded string: whitespace is space, tab, LF and CR only (so a byte order mark is
 * not), member names keep their order and duplicates, numbers keep their text.
 */
export class JsonParser {
  pos = 0;
  private depth = 0;
  constructor(private readonly s: string) {}

  space(): void {
    while (this.pos < this.s.length && ' \t\n\r'.includes(this.s[this.pos]!)) this.pos++;
  }

  value(): JValue {
    this.space();
    const c = this.s[this.pos];
    if (c !== '{' && c !== '[') return this.scalarOrContainer();
    // Objects and arrays nest at most MAX_JSON_DEPTH deep (deeper is not JSON to a reader); this also
    // keeps a hostile input from exhausting the stack of this recursive parser.
    if (this.depth >= MAX_JSON_DEPTH) throw new NotJson();
    this.depth++;
    try {
      return this.scalarOrContainer();
    } finally {
      this.depth--;
    }
  }

  private scalarOrContainer(): JValue {
    const c = this.s[this.pos];
    if (c === '{') {
      this.pos++;
      const members: (readonly [string, JValue])[] = [];
      this.space();
      if (this.s[this.pos] === '}') {
        this.pos++;
        return { kind: 'object', members };
      }
      for (;;) {
        this.space();
        if (this.s[this.pos] !== '"') throw new NotJson();
        const name = this.str();
        this.space();
        if (this.s[this.pos] !== ':') throw new NotJson();
        this.pos++;
        // A name with an unpaired surrogate is none of the four keys; the leading lone surrogate keeps
        // it apart from every decoded well-formed name.
        members.push([name.wellFormed ? name.text : `\ud800${name.text}`, this.value()]);
        this.space();
        const d = this.s[this.pos++];
        if (d === '}') return { kind: 'object', members };
        if (d !== ',') throw new NotJson();
      }
    }
    if (c === '[') {
      this.pos++;
      this.space();
      if (this.s[this.pos] === ']') {
        this.pos++;
        return { kind: 'other', items: [] };
      }
      const items: JValue[] = [];
      for (;;) {
        items.push(this.value());
        this.space();
        const d = this.s[this.pos++];
        if (d === ']') return { kind: 'other', items };
        if (d !== ',') throw new NotJson();
      }
    }
    if (c === '"') return this.str();
    if (c === '-' || (c !== undefined && c >= '0' && c <= '9')) return this.number();
    for (const lit of ['true', 'false', 'null']) {
      if (this.s.startsWith(lit, this.pos)) {
        this.pos += lit.length;
        return { kind: 'other' };
      }
    }
    throw new NotJson();
  }

  private hex4(at: number): number | undefined {
    const h = this.s.slice(at, at + 4);
    return /^[0-9a-fA-F]{4}$/.test(h) ? parseInt(h, 16) : undefined;
  }

  private str(): JStr {
    this.pos++;
    let out = '';
    let wellFormed = true;
    for (;;) {
      if (this.pos >= this.s.length) throw new NotJson();
      const c = this.s.charCodeAt(this.pos);
      if (c === 0x22) {
        this.pos++;
        return { kind: 'string', text: out, wellFormed };
      }
      if (c < 0x20) throw new NotJson();
      if (c !== 0x5c) {
        out += this.s[this.pos++];
        continue;
      }
      const e = this.s[this.pos + 1];
      const short: Record<string, string> = { '"': '"', '\\': '\\', '/': '/', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t' };
      if (e !== undefined && short[e] !== undefined) {
        out += short[e];
        this.pos += 2;
        continue;
      }
      if (e !== 'u') throw new NotJson();
      const unit = this.hex4(this.pos + 2);
      if (unit === undefined) throw new NotJson();
      this.pos += 6;
      if (unit >= 0xd800 && unit <= 0xdbff) {
        const low = this.s.startsWith('\\u', this.pos) ? this.hex4(this.pos + 2) : undefined;
        if (low !== undefined && low >= 0xdc00 && low <= 0xdfff) {
          out += String.fromCharCode(unit, low);
          this.pos += 6;
        } else {
          wellFormed = false;
        }
      } else if (unit >= 0xdc00 && unit <= 0xdfff) {
        wellFormed = false;
      } else {
        out += String.fromCharCode(unit);
      }
    }
  }

  private number(): JNum {
    NUMBER.lastIndex = this.pos;
    const m = NUMBER.exec(this.s);
    if (m === null) throw new NotJson();
    // "01" leaves a digit behind, which the caller refuses as trailing data.
    this.pos += m[0].length;
    return { kind: 'number', text: m[0] };
  }
}

const utf8Strict = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

/** Optional entry-level guidance_milli bounds for 4-member diffusion / ivc4 order inputs. */
export interface ImgvidGuidanceBoundsOptions {
  readonly guidanceMilliMin?: number;
  readonly guidanceMilliMax?: number;
  readonly profile?: string;
  readonly cfgRule?: string;
}

type ImgvidModelOrBounds = ImgvidModel | { readonly model: ImgvidModel } | ImgvidGuidanceBoundsOptions;

function isOrderInputForm(arg: ImgvidOrderInputForm | ImgvidModelOrBounds): arg is ImgvidOrderInputForm {
  return 'reference' in arg && arg.reference !== undefined && !('specs' in arg) && !('model' in arg);
}

function isWrappedModel(arg: ImgvidModelOrBounds): arg is { readonly model: ImgvidModel } {
  return 'model' in arg;
}

function isImgvidModel(arg: ImgvidModel | ImgvidGuidanceBoundsOptions): arg is ImgvidModel {
  return 'specs' in arg && Array.isArray(arg.specs);
}

function unwrapModelOrBounds(
  arg?: ImgvidOrderInputForm | ImgvidModelOrBounds,
): { readonly form?: ImgvidOrderInputForm; readonly min: number; readonly max: number } {
  if (arg === undefined) return { min: 1001, max: 20000 };
  if (isOrderInputForm(arg)) {
    return { form: arg, min: arg.guidanceMilliMin, max: arg.guidanceMilliMax };
  }
  const unwrapped: ImgvidModel | ImgvidGuidanceBoundsOptions = isWrappedModel(arg) ? arg.model : arg;
  if (isImgvidModel(unwrapped) && unwrapped.orderInput !== undefined) {
    const oi = unwrapped.orderInput;
    return { form: oi, min: oi.guidanceMilliMin, max: oi.guidanceMilliMax };
  }
  const bounds = imgvidModelGuidanceMilliBounds(unwrapped);
  return { min: bounds.min, max: bounds.max };
}

/**
 * Reads an order input as the contract does: the four members, or the first rule the bytes break.
 * Whitespace, member order and string escapes are free.
 *
 * Pass `modelOrBounds` for an entry with top-level guidance bounds (e.g. `ivc4` with
 * `guidance_milli_min = 1000`); when omitted, uses the legacy base bounds `(1000, 20000]`.
 */
export function parseImgvidOrderInput(
  bytes: Uint8Array,
  modelOrBounds?: ImgvidModelOrBounds,
):
  | { readonly ok: true; readonly input: ImgvidOrderInput }
  | { readonly ok: false; readonly reason: ImgvidOrderInputRejection } {
  const no = (reason: ImgvidOrderInputRejection) => ({ ok: false, reason }) as const;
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
  const strs = KEYS.slice(0, 3).map((k) => members.get(k)!);
  const g = members.get('guidance_milli')!;
  if (strs.some((s) => s.kind !== 'string') || g.kind !== 'number' || /[.eE]/.test(g.text)) return no('wrong_type');
  const [prompt, negative, seed] = strs as JStr[];
  if (!prompt!.wellFormed || !negative!.wellFormed || !seed!.wellFormed) return no('invalid_utf8');
  if (prompt!.text === '') return no('prompt_empty');
  if (!/^(?:0|[1-9][0-9]*)$/.test(seed!.text)) return no('seed_format');
  const seedValue = BigInt(seed!.text);
  if (seedValue >= SEED_LIMIT) return no('seed_range');
  const { min, max } = unwrapModelOrBounds(modelOrBounds);
  const gm = BigInt(g.text);
  if (gm < BigInt(min) || gm > BigInt(max)) return no('guidance_range');
  return { ok: true, input: { prompt: prompt!.text, negativePrompt: negative!.text, seed: seedValue, guidanceMilli: Number(gm) } };
}

/** The first rule a complete input breaks, or undefined. */
function inputRejection(i: ImgvidOrderInput, minGuidance = 1001, maxGuidance = 20000): ImgvidOrderInputRejection | undefined {
  if (typeof i.prompt !== 'string' || typeof i.negativePrompt !== 'string' || typeof i.seed !== 'bigint' || !Number.isSafeInteger(i.guidanceMilli)) {
    return 'wrong_type';
  }
  if (!isWellFormedUtf16(i.prompt) || !isWellFormedUtf16(i.negativePrompt)) return 'invalid_utf8';
  if (i.prompt === '') return 'prompt_empty';
  if (i.seed < 0n || i.seed >= SEED_LIMIT) return 'seed_range';
  if (i.guidanceMilli < minGuidance || i.guidanceMilli > maxGuidance) return 'guidance_range';
  return undefined;
}

/**
 * The order input's bytes for a complete input: compact JSON, members in sorted order, seed as a
 * decimal string. Throws SDK_LOCAL_IMGVID_INPUT_INVALID (`details.reason`, the contract's rule
 * name) for an input a reader would refuse. Draw the seed once, before signing (randomImgvidSeed),
 * and keep these bytes: input_hash is their SHA-256.
 *
 * Accepts an optional `ImgvidOrderInputForm`, an `ImgvidModel` (or `ImgvidRegisteredModel`), or
 * `{ guidanceMilliMin?, guidanceMilliMax? }` (e.g. `1000..20000` for `ivc4` distilled video).
 * When omitted, uses the legacy base bounds `1001..20000` (`(1000, 20000]`).
 */
export function imgvidOrderInputJson(
  input: ImgvidOrderInput,
  formOrModel?: ImgvidOrderInputForm | ImgvidModelOrBounds,
): string {
  const { form, min, max } = unwrapModelOrBounds(formOrModel);
  if (form !== undefined) return imgvidRefOrderInputJson(input, form);
  if (input.referenceImages !== undefined && input.referenceImages.length > 0) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_IMGVID_INPUT_INVALID', 'image/video order input: this model takes no reference images',
      { details: { reason: 'unknown_key' } });
  }
  if (input.loras !== undefined && input.loras.length > 0) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_IMGVID_INPUT_INVALID', 'image/video order input: this model takes no LoRA',
      { details: { reason: 'unknown_key' } });
  }
  if (input.strengthMilli !== undefined) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_IMGVID_INPUT_INVALID', 'image/video order input: this model takes no strength_milli',
      { details: { reason: 'unknown_key' } });
  }
  const reason = inputRejection(input, min, max);
  if (reason !== undefined) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_IMGVID_INPUT_INVALID', `image/video order input: ${reason}`, { details: { reason } });
  }
  return `{"guidance_milli":${input.guidanceMilli},"negative_prompt":${JSON.stringify(input.negativePrompt)},"prompt":${JSON.stringify(input.prompt)},"seed":"${input.seed}"}`;
}

/**
 * The five-member input of an entry with an order_input block (wire ANCHOR_DIFFUSION_REFERENCE_IMAGES_V1
 * section 2): compact JSON, members in sorted order, references as standard base64. Throws
 * SDK_LOCAL_IMGVID_INPUT_INVALID (`details.reason`) for an input a reader would refuse, including
 * every PNG rule the dispatch Builder applies (the image data is inflated and its rows checked), and
 * any reference with a chunk other than IHDR, IDAT and IEND (checkImgvidReferencePng).
 *
 * With a lora block in the form (wire ANCHOR_DIFFUSION_LORA_V1 section 2) the input has a sixth
 * member, `loras`, written in the caller's order (application order) with each element's members
 * sorted; its rules come after the reference images: hash format, strength range, duplicate file,
 * count. Without the block a non-empty `loras` is refused (`unknown_key`).
 *
 * P1 entries (cortex 4109bf9, wire D-10): a 'nullable' negative prompt (or allow_null_negative_prompt)
 * is written as `"negative_prompt":null` when the input's is null, which is not the same order as
 * ""; at most one reference image (more is `mask_not_supported`); with allow_strength_milli an
 * image-to-image input may carry `strength_milli` in (0, 1000], written last. The SDK always
 * writes each LoRA's scale_milli (imgvidResolveLoraChoices fills a left-out one from the whitelist).
 */
export function imgvidRefOrderInputJson(input: ImgvidOrderInput, form: ImgvidOrderInputForm): string {
  const fail = (reason: ImgvidOrderInputRejection, detail = ''): never => {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_IMGVID_INPUT_INVALID', `image/video order input: ${reason}${detail ? `: ${detail}` : ''}`,
      { details: { reason } });
  };
  const refs = input.referenceImages ?? [];
  const lb = form.lora;
  const loras: unknown = input.loras === undefined ? [] : input.loras;
  const strength = input.strengthMilli;
  const nullNeg = input.negativePrompt === null;
  if (lb === undefined && Array.isArray(loras) && loras.length > 0) fail('unknown_key', 'this model takes no LoRA');
  if (strength !== undefined && form.allowStrengthMilli !== true) fail('unknown_key', 'this model takes no strength_milli');
  if (typeof input.prompt !== 'string' || !(typeof input.negativePrompt === 'string' || (nullNeg && imgvidAllowsNullNegativePrompt(form))) ||
      typeof input.seed !== 'bigint' || !Number.isSafeInteger(input.guidanceMilli) || (strength !== undefined && !Number.isSafeInteger(strength)) ||
      !Array.isArray(refs) || refs.some((r) => !(r instanceof Uint8Array)) || !imgvidLorasWellTyped(loras)) fail('wrong_type');
  if (!isWellFormedUtf16(input.prompt) || (!nullNeg && !isWellFormedUtf16(input.negativePrompt as string))) fail('invalid_utf8');
  if (input.prompt === '') fail('prompt_empty');
  if (input.seed < 0n || input.seed >= SEED_LIMIT) fail('seed_range');
  if (input.guidanceMilli < form.guidanceMilliMin || input.guidanceMilli > form.guidanceMilliMax) fail('guidance_range');
  if (form.negativePrompt === 'empty' && (nullNeg || input.negativePrompt !== '')) fail('negative_prompt_not_empty');
  if (imgvidOrderInputIsP1(form) && refs.length > 1) fail('mask_not_supported', 'this model takes at most one reference image and no mask');
  if (strength !== undefined) {
    if (refs.length === 0) fail('strength_milli_requires_reference_image');
    if (strength <= 0 || strength > 1000) fail('strength_range');
  }
  refs.forEach((png, i) => {
    const why = checkImgvidReferencePng(png, form);
    if (why !== undefined) fail('reference_png', `reference_images[${i}]: ${why}`);
  });
  if (lb !== undefined) {
    const why = imgvidLoraRejection(loras as readonly ImgvidLora[], lb);
    if (why !== undefined) fail(why);
  }
  const b64 = refs.map((r) => `"${imgvidBase64(r)}"`).join(',');
  const lorasMember = lb !== undefined ? `"loras":${imgvidLorasJson(loras as readonly ImgvidLora[])},` : '';
  const neg = nullNeg ? 'null' : JSON.stringify(input.negativePrompt);
  const strengthMember = strength !== undefined ? `,"strength_milli":${strength}` : '';
  return `{"guidance_milli":${input.guidanceMilli},${lorasMember}"negative_prompt":${neg},"prompt":${JSON.stringify(input.prompt)},"reference_images":[${b64}],"seed":"${input.seed}"${strengthMember}}`;
}
