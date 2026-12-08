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

/** An entry's `order_input` block. */
export interface ImgvidOrderInputForm {
  readonly form: typeof IMGVID_REF_INPUT_FORM;
  readonly guidanceMilliMin: number;
  readonly guidanceMilliMax: number;
  /** 'empty': the negative prompt must be "" (no negative branch). */
  readonly negativePrompt: 'empty' | 'any';
  readonly reference: { readonly format: 'png-rgb8'; readonly width: number; readonly height: number; readonly maxBytes: number };
  /** The LoRA block (wire ANCHOR_DIFFUSION_LORA_V1): the input has a sixth member `loras`. */
  readonly lora?: ImgvidLoraForm;
}

const bad = (why: string): TrueOpenError =>
  new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_IMGVID_REGISTRY_INVALID', `image/video registry: ${why}`);

const posInt = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v > 0;

/** Reads an entry's order_input block (undefined when the entry has none). */
export function imgvidOrderInputFormFromJson(raw: unknown, where: string): ImgvidOrderInputForm | undefined {
  if (raw === undefined || raw === null) return undefined;
  if (typeof raw !== 'object') throw bad(`${where}.order_input is not an object`);
  const o = raw as Record<string, unknown>;
  if (o['form'] !== IMGVID_REF_INPUT_FORM) throw bad(`${where}.order_input.form ${JSON.stringify(o['form'])} is not supported`);
  const gmin = o['guidance_milli_min'];
  const gmax = o['guidance_milli_max'];
  if (!posInt(gmin) || !posInt(gmax) || gmax < gmin) throw bad(`${where}.order_input guidance range is malformed`);
  const neg = o['negative_prompt'];
  if (neg !== 'empty' && neg !== 'any') throw bad(`${where}.order_input.negative_prompt is not empty or any`);
  const r = o['reference'] as Record<string, unknown> | undefined;
  if (typeof r !== 'object' || r === null || r['format'] !== 'png-rgb8' || !posInt(r['width']) || !posInt(r['height']) || !posInt(r['max_bytes'])) {
    throw bad(`${where}.order_input.reference is malformed`);
  }
  const lora = imgvidLoraFormFromJson(o['lora'], `${where}.order_input`);
  return {
    form: IMGVID_REF_INPUT_FORM,
    guidanceMilliMin: gmin,
    guidanceMilliMax: gmax,
    negativePrompt: neg,
    reference: { format: 'png-rgb8', width: r['width'] as number, height: r['height'] as number, maxBytes: r['max_bytes'] as number },
    ...(lora !== undefined ? { lora } : {}),
  };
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
 */
export function checkImgvidReferencePng(png: Uint8Array, form: ImgvidOrderInputForm): string | undefined {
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
