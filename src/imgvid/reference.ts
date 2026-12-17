import { TrueOpenError } from '../errors/errors';
import { zlibInflateStrict } from './inflate';
import { imgvidLoraFormFromJson } from './lora';
import type { ImgvidLoraForm } from './lora';

/**
 * Reference images in image orders (wire docs/ANCHOR_DIFFUSION_REFERENCE_IMAGES_V1.md). A registry
 * entry with an `order_input` block of form `imgvid-ref-v1` takes a five-member input: the base
 * input plus `reference_images`, standard base64 PNGs of one registered size (8-bit RGB, not
 * interlaced, only the IHDR, IDAT and IEND chunks). Guidance range and an empty negative prompt
 * are per entry; each spec says how many references it takes (`references`).
 */

export const IMGVID_REF_INPUT_FORM = 'imgvid-ref-v1';

/** The reference image formats: `png-rgb8` (canonical PNG of one registered size) or `image-10mb` (P1: PNG, JPEG or WebP up to the registered bounds). */
export type ImgvidReferenceFormat = 'png-rgb8' | 'image-10mb';

/** An entry's `order_input` block. */
export interface ImgvidOrderInputForm {
  readonly form: typeof IMGVID_REF_INPUT_FORM;
  readonly guidanceMilliMin: number;
  readonly guidanceMilliMax: number;
  /**
   * 'empty': the negative prompt must be "" (no negative branch). 'any': any string. 'nullable'
   * (P1, wire/cortex D-10): any string or null, and null is not "": null runs the entry's registered
   * default negative prompt, "" runs none.
   */
  readonly negativePrompt: 'empty' | 'any' | 'nullable';
  /** The entry's `allow_null_negative_prompt` (P1): negative_prompt may be null even when the mode is not 'nullable'. */
  readonly allowNullNegativePrompt?: boolean;
  /** The entry's `allow_strength_milli` (P1): an image-to-image input may carry `strength_milli` in (0, 1000]. */
  readonly allowStrengthMilli?: boolean;
  /** The entry's `default_strength_milli` (P1), in [0, 1000]; absent when not registered. */
  readonly defaultStrengthMilli?: number;
  /** The entry's `reference_roles` (`[]`, `["image"]` or `["image", "mask"]`); absent when not registered. */
  readonly referenceRoles?: readonly string[];
  /**
   * The reference images: for `png-rgb8` width, height and maxBytes are the registered size and
   * limit; for `image-10mb` they are upper bounds, 0 meaning the default (2048, 2048, 10 MiB).
   */
  readonly reference: { readonly format: ImgvidReferenceFormat; readonly width: number; readonly height: number; readonly maxBytes: number };
  /** The LoRA block (wire ANCHOR_DIFFUSION_LORA_V1): the input has a sixth member `loras`. */
  readonly lora?: ImgvidLoraForm;
}

/**
 * Whether the block is in P1 mode (cortex `OrderInputSpec.isP1Mode`): it registers a nullable
 * negative prompt, an image-to-image strength or the `image-10mb` reference format. A P1 input
 * takes at most one reference image and no mask, and its LoRAs may leave out scale_milli.
 */
export function imgvidOrderInputIsP1(form: ImgvidOrderInputForm | undefined): boolean {
  if (form === undefined) return false;
  return form.allowNullNegativePrompt === true || form.allowStrengthMilli === true || form.negativePrompt === 'nullable' || form.reference.format === 'image-10mb';
}

/** Whether the block takes `"negative_prompt": null` (cortex `allowsNullNegativePrompt`). */
export function imgvidAllowsNullNegativePrompt(form: ImgvidOrderInputForm | undefined): boolean {
  return form !== undefined && (form.allowNullNegativePrompt === true || form.negativePrompt === 'nullable');
}

const bad = (why: string): TrueOpenError =>
  new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_IMGVID_REGISTRY_INVALID', `image/video registry: ${why}`);

const posInt = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v > 0;

const nonNegInt = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;

function optionalBool(o: Record<string, unknown>, key: string, where: string): boolean | undefined {
  const v = o[key];
  if (v === undefined || v === null) return undefined;
  if (typeof v !== 'boolean') throw bad(`${where}.order_input.${key} is not a boolean`);
  return v;
}

/** Reads an entry's order_input block (undefined when the entry has none), with the rules of cortex `OrderInputSpec.validate`. */
export function imgvidOrderInputFormFromJson(raw: unknown, where: string): ImgvidOrderInputForm | undefined {
  if (raw === undefined || raw === null) return undefined;
  if (typeof raw !== 'object') throw bad(`${where}.order_input is not an object`);
  const o = raw as Record<string, unknown>;
  if (o['form'] !== IMGVID_REF_INPUT_FORM) throw bad(`${where}.order_input.form ${JSON.stringify(o['form'])} is not supported`);
  const gmin = o['guidance_milli_min'];
  const gmax = o['guidance_milli_max'];
  if (!posInt(gmin) || !posInt(gmax) || gmax < gmin) throw bad(`${where}.order_input guidance range is malformed`);
  const neg = o['negative_prompt'];
  if (neg !== 'empty' && neg !== 'any' && neg !== 'nullable') throw bad(`${where}.order_input.negative_prompt is not empty, any or nullable`);
  const allowNull = optionalBool(o, 'allow_null_negative_prompt', where);
  const allowStrength = optionalBool(o, 'allow_strength_milli', where);
  const dsm = o['default_strength_milli'];
  if (dsm !== undefined && dsm !== null && (!nonNegInt(dsm) || dsm > 1000)) throw bad(`${where}.order_input.default_strength_milli is not an integer in [0, 1000]`);
  const rolesRaw = o['reference_roles'];
  let roles: string[] | undefined;
  if (rolesRaw !== undefined && rolesRaw !== null) {
    if (!Array.isArray(rolesRaw) || !rolesRaw.every((x) => typeof x === 'string')) throw bad(`${where}.order_input.reference_roles is not a list of strings`);
    roles = rolesRaw as string[];
  }
  const r = o['reference'] as Record<string, unknown> | undefined;
  if (typeof r !== 'object' || r === null) throw bad(`${where}.order_input.reference is malformed`);
  const format = r['format'];
  if (format === 'png-rgb8') {
    if (!posInt(r['width']) || !posInt(r['height']) || !posInt(r['max_bytes'])) throw bad(`${where}.order_input.reference is malformed`);
  } else if (format === 'image-10mb') {
    if (!nonNegInt(r['width'] ?? 0) || !nonNegInt(r['height'] ?? 0) || !nonNegInt(r['max_bytes'] ?? 0)) {
      throw bad(`${where}.order_input.reference is malformed`);
    }
  } else {
    throw bad(`${where}.order_input.reference is malformed`);
  }
  const lora = imgvidLoraFormFromJson(o['lora'], `${where}.order_input`);
  const out: ImgvidOrderInputForm = {
    form: IMGVID_REF_INPUT_FORM,
    guidanceMilliMin: gmin,
    guidanceMilliMax: gmax,
    negativePrompt: neg,
    ...(allowNull !== undefined ? { allowNullNegativePrompt: allowNull } : {}),
    ...(allowStrength !== undefined ? { allowStrengthMilli: allowStrength } : {}),
    ...(typeof dsm === 'number' ? { defaultStrengthMilli: dsm } : {}),
    ...(roles !== undefined ? { referenceRoles: roles } : {}),
    reference: {
      format,
      width: (r['width'] ?? 0) as number,
      height: (r['height'] ?? 0) as number,
      maxBytes: (r['max_bytes'] ?? 0) as number,
    },
    ...(lora !== undefined ? { lora } : {}),
  };
  if (roles !== undefined && roles.length > 0) {
    if (imgvidOrderInputIsP1(out) && roles.length > 1) throw bad(`${where}.order_input: a P1 order_input refuses mask reference_roles`);
    if (roles.length > 2 || roles[0] !== 'image' || (roles.length === 2 && roles[1] !== 'mask')) {
      throw bad(`${where}.order_input.reference_roles must be ["image"] or ["image", "mask"]`);
    }
  }
  return out;
}

const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

/** Standard base64 with padding (RFC 4648 section 4), the canonical form the contract requires. */
export function imgvidBase64(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const a = bytes[i]!;
    const b = i + 1 < bytes.length ? bytes[i + 1]! : 0;
    const c = i + 2 < bytes.length ? bytes[i + 2]! : 0;
    const n = (a << 16) | (b << 8) | c;
    out += B64[(n >> 18) & 63]! + B64[(n >> 12) & 63]!;
    out += i + 1 < bytes.length ? B64[(n >> 6) & 63]! : '=';
    out += i + 2 < bytes.length ? B64[n & 63]! : '=';
  }
  return out;
}

/** Strict canonical decoding: undefined for anything but canonical standard base64. */
export function imgvidBase64Decode(s: string): Uint8Array | undefined {
  if (s.length === 0 || s.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(s)) return undefined;
  const pad = s.endsWith('==') ? 2 : s.endsWith('=') ? 1 : 0;
  const out = new Uint8Array((s.length / 4) * 3 - pad);
  let o = 0;
  for (let i = 0; i < s.length; i += 4) {
    const v = [0, 1, 2, 3].map((k) => (s[i + k] === '=' ? 0 : B64.indexOf(s[i + k]!)));
    const n = (v[0]! << 18) | (v[1]! << 12) | (v[2]! << 6) | v[3]!;
    if (o < out.length) out[o++] = (n >> 16) & 255;
    if (o < out.length) out[o++] = (n >> 8) & 255;
    if (o < out.length) out[o++] = n & 255;
  }
  return imgvidBase64(out) === s ? out : undefined;
}

let crcTable: Uint32Array | undefined;
function crc32(parts: readonly Uint8Array[]): number {
  if (crcTable === undefined) {
    crcTable = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
      crcTable[n] = c >>> 0;
    }
  }
  let c = 0xffffffff;
  for (const p of parts) for (const x of p) c = crcTable[(c ^ x) & 255]! ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

const SIG = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];

/**
 * The PNG rules of section 3.2, as the dispatch Builder applies them, plus the canonical chunk
 * set: size limit, signature, chunk CRCs and types, IHDR first with the registered size, 8-bit
 * RGB, not interlaced, IEND last and empty, nothing after it, and **no chunk other than IHDR, IDAT
 * and IEND** (a canonical reference PNG carries no ancillary chunk and no PLTE: a reader that
 * applied or choked on one would see other pixels or refuse the order after dispatch). The IDAT
 * run is one complete zlib stream that inflates to exactly height x (1 + 3 x width) bytes (never
 * more is inflated), with every row's filter type in 0..4. Returns why it fails, or undefined.
 * For an `image-10mb` entry the rules are those of checkImgvidReferenceImage10mb instead.
 */
export function checkImgvidReferencePng(png: Uint8Array, form: ImgvidOrderInputForm): string | undefined {
  if (form.reference.format === 'image-10mb') return checkImgvidReferenceImage10mb(png, form.reference.width, form.reference.height, form.reference.maxBytes);
  const { width, height, maxBytes } = form.reference;
  if (png.length > maxBytes) return `larger than ${maxBytes} bytes`;
  if (png.length < 8 || SIG.some((b, i) => png[i] !== b)) return 'not a PNG';
  const dv = new DataView(png.buffer, png.byteOffset, png.byteLength);
  const types: string[] = [];
  let ihdr: Uint8Array | undefined;
  const idatData: Uint8Array[] = [];
  let iendEmpty = false;
  let pos = 8;
  for (;;) {
    if (pos + 12 > png.length) return 'truncated chunk';
    const n = dv.getUint32(pos);
    if (n > 0x7fffffff || pos + 12 + n > png.length) return 'chunk length';
    const typeBytes = png.subarray(pos + 4, pos + 8);
    const data = png.subarray(pos + 8, pos + 8 + n);
    if (crc32([typeBytes, data]) !== dv.getUint32(pos + 8 + n)) return 'chunk CRC';
    if ([...typeBytes].some((c) => !((c >= 65 && c <= 90) || (c >= 97 && c <= 122)))) return 'chunk type';
    const t = String.fromCharCode(...typeBytes);
    types.push(t);
    if (t === 'IHDR' && ihdr === undefined) ihdr = data;
    if (t === 'IDAT') idatData.push(data);
    pos += 12 + n;
    if (t === 'IEND') {
      iendEmpty = n === 0;
      break;
    }
  }
  if (pos !== png.length) return 'data after IEND';
  if (types[0] !== 'IHDR' || types.filter((t) => t === 'IHDR').length !== 1 || types.filter((t) => t === 'IEND').length !== 1 || !iendEmpty) {
    return 'IHDR/IEND placement';
  }
  for (const t of types) {
    if (t !== 'IHDR' && t !== 'IDAT' && t !== 'IEND') return `chunk ${t} not allowed (a reference PNG has only IHDR, IDAT and IEND)`;
  }
  if (ihdr === undefined || ihdr.length !== 13) return 'IHDR length';
  const hv = new DataView(ihdr.buffer, ihdr.byteOffset, 13);
  if (hv.getUint32(0) !== width || hv.getUint32(4) !== height) {
    return `size ${hv.getUint32(0)}x${hv.getUint32(4)}, the registered reference size is ${width}x${height}`;
  }
  if (ihdr[8] !== 8 || ihdr[9] !== 2 || ihdr[10] !== 0 || ihdr[11] !== 0 || ihdr[12] !== 0) return 'must be 8-bit RGB, not interlaced';
  const idat = types.flatMap((t, i) => (t === 'IDAT' ? [i] : []));
  if (idat.length === 0 || idat[idat.length - 1]! - idat[0]! !== idat.length - 1) return 'IDAT chunks missing or not consecutive';
  const rowLen = 1 + 3 * width;
  const raw = zlibInflateStrict(concat(idatData), height * rowLen);
  if (raw === undefined || raw.length !== height * rowLen) return 'image data does not inflate to the image size';
  for (let y = 0; y < height; y++) if (raw[y * rowLen]! > 4) return 'row filter type';
  return undefined;
}

function concat(parts: readonly Uint8Array[]): Uint8Array {
  if (parts.length === 1) return parts[0]!;
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

/** The `image-10mb` defaults (cortex effective_steps.go DefaultP1RefMaxDim / DefaultP1RefMaxBytes). */
export const IMGVID_P1_REF_MAX_DIM = 2048;
export const IMGVID_P1_REF_MAX_BYTES = 10 * 1024 * 1024;

/**
 * The P1 `image-10mb` reference rule (cortex `CheckReferenceImage10MB`): not empty, at most
 * maxBytes (0: 10 MiB), a PNG, JPEG or WebP whose header gives a size in [1, maxWidth] x
 * [1, maxHeight] (0: 2048). Only the header is read here; the Builder and the Worker decode the
 * image. This is a pre-screen, not the Builder's rule: they read PNG and JPEG with Go's
 * image.DecodeConfig, which also refuses what this does not check (JPEG other than 8-bit
 * SOF0/1/2 or with unsupported components or sampling, a non-JFIF JPEG cut before SOS, a PNG with
 * an invalid IHDR field combination or a palette image without PLTE), and accepts fill bytes
 * before a JPEG marker, which this refuses. Returns why it fails, or undefined.
 */
export function checkImgvidReferenceImage10mb(b: Uint8Array, maxWidth: number, maxHeight: number, maxBytes: number): string | undefined {
  const limit = maxBytes > 0 ? maxBytes : IMGVID_P1_REF_MAX_BYTES;
  const mw = maxWidth > 0 ? maxWidth : IMGVID_P1_REF_MAX_DIM;
  const mh = maxHeight > 0 ? maxHeight : IMGVID_P1_REF_MAX_DIM;
  if (b.length === 0 || b.length > limit) return `reference image size ${b.length} out of bounds (1..${limit})`;
  const dims = imageHeaderSize(b);
  if (typeof dims === 'string') return dims;
  const [w, h] = dims;
  if (w === 0 || h === 0 || w > mw || h > mh) return `reference image dimensions ${w}x${h} out of bounds (1..${mw} x 1..${mh})`;
  return undefined;
}

const ascii = (b: Uint8Array, at: number, n: number): string => String.fromCharCode(...b.subarray(at, at + n));

/** Width and height from a PNG, JPEG or WebP header, or why none was found. */
function imageHeaderSize(b: Uint8Array): [number, number] | string {
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  if (b.length >= 30 && ascii(b, 0, 4) === 'RIFF' && ascii(b, 8, 4) === 'WEBP') {
    const chunk = ascii(b, 12, 4);
    if (chunk === 'VP8 ') {
      if (b[23] !== 0x9d || b[24] !== 0x01 || b[25] !== 0x2a) return 'malformed WebP VP8 frame tag';
      return [dv.getUint16(26, true) & 0x3fff, dv.getUint16(28, true) & 0x3fff];
    }
    if (chunk === 'VP8L') {
      if (b[20] !== 0x2f) return 'malformed WebP VP8L signature';
      const bits = dv.getUint32(21, true);
      return [(bits & 0x3fff) + 1, ((bits >>> 14) & 0x3fff) + 1];
    }
    if (chunk === 'VP8X') {
      return [(b[24]! | (b[25]! << 8) | (b[26]! << 16)) + 1, (b[27]! | (b[28]! << 8) | (b[29]! << 16)) + 1];
    }
    return 'unsupported WebP chunk';
  }
  if (b.length >= 8 && SIG.every((x, i) => b[i] === x)) {
    if (b.length < 33 || dv.getUint32(8) !== 13 || ascii(b, 12, 4) !== 'IHDR') return 'decode reference image: PNG without IHDR';
    if (crc32([b.subarray(12, 16), b.subarray(16, 29)]) !== dv.getUint32(29)) return 'decode reference image: PNG IHDR CRC';
    return [dv.getUint32(16), dv.getUint32(20)];
  }
  if (b.length >= 4 && b[0] === 0xff && b[1] === 0xd8) {
    let pos = 2;
    while (pos + 4 <= b.length) {
      if (b[pos] !== 0xff) return 'decode reference image: malformed JPEG marker';
      const marker = b[pos + 1]!;
      if (marker === 0xff) {
        pos++;
        continue;
      }
      if (marker === 0xd8 || (marker >= 0xd0 && marker <= 0xd7) || marker === 0x01) {
        pos += 2;
        continue;
      }
      const len = dv.getUint16(pos + 2);
      if (len < 2 || pos + 2 + len > b.length) return 'decode reference image: truncated JPEG segment';
      // SOF0..SOF15 except DHT (C4), JPG (C8) and DAC (CC)
      if (marker >= 0xc0 && marker <= 0xcf && marker !== 0xc4 && marker !== 0xc8 && marker !== 0xcc) {
        if (len < 7) return 'decode reference image: short JPEG frame header';
        return [dv.getUint16(pos + 7), dv.getUint16(pos + 5)];
      }
      pos += 2 + len;
    }
    return 'decode reference image: JPEG without a frame header';
  }
  return 'unsupported reference image format';
}
