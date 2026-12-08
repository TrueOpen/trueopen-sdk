/**
 * A strict zlib (RFC 1950) / DEFLATE (RFC 1951) decoder with an output cap, for checking reference
 * PNGs before signing (wire docs/ANCHOR_DIFFUSION_REFERENCE_IMAGES_V1.md section 3.2). Pure
 * TypeScript so the SDK's browser build needs no zlib binding.
 *
 * It is at least as strict as the dispatch Builder's reader (Go compress/zlib): compression method
 * 8 with a window of at most 32 KiB, a valid header check, no preset dictionary, complete Huffman
 * codes (or one code of length 1), no reserved block type or symbol, no distance before the start
 * of the output, the Adler-32 checksum, and no byte after the stream. Anything else, and any
 * output beyond `maxOutput` bytes, returns undefined.
 */

class Corrupt extends Error {}

const LEN_BASE = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
const LEN_EXTRA = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
const DIST_BASE = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
const DIST_EXTRA = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
const CL_ORDER = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

/** A canonical Huffman code: per bit length, how many codes, and the symbols in code order. */
interface Huffman {
  counts: Uint16Array;
  symbols: Uint16Array;
  /** 0 when no symbol has a length (usable only if it is never read). */
  maxLen: number;
}

function huffman(lengths: ArrayLike<number>): Huffman {
  const counts = new Uint16Array(16);
  let maxLen = 0;
  for (let i = 0; i < lengths.length; i++) {
    const n = lengths[i]!;
    counts[n]!++;
    if (n > maxLen) maxLen = n;
  }
  counts[0] = 0;
  if (maxLen > 0) {
    // Complete, or the single degenerate code of length 1 (as Go and zlib accept).
    let code = 0;
    let used = 0;
    for (let len = 1; len <= maxLen; len++) {
      code = (code << 1) + counts[len]!;
      used += counts[len]!;
    }
    if (code !== 1 << maxLen && !(used === 1 && maxLen === 1)) throw new Corrupt('incomplete or over-subscribed code');
  }
  const offs = new Uint16Array(16);
  for (let len = 1; len < 15; len++) offs[len + 1] = offs[len]! + counts[len]!;
  const symbols = new Uint16Array(lengths.length);
  for (let i = 0; i < lengths.length; i++) if (lengths[i]! !== 0) symbols[offs[lengths[i]!]!++] = i;
  return { counts, symbols, maxLen };
}

class Reader {
  pos = 0;
  private bitBuf = 0;
  private bitCnt = 0;
  constructor(readonly src: Uint8Array, readonly end: number) {}
  bits(n: number): number {
    while (this.bitCnt < n) {
      if (this.pos >= this.end) throw new Corrupt('unexpected end of stream');
      this.bitBuf |= this.src[this.pos++]! << this.bitCnt;
      this.bitCnt += 8;
    }
    const v = this.bitBuf & ((1 << n) - 1);
    this.bitBuf >>>= n;
    this.bitCnt -= n;
    return v;
  }
  /** Drops the bits left in the current byte. */
  align(): void {
    this.bitBuf = 0;
    this.bitCnt = 0;
  }
  decode(h: Huffman): number {
    let code = 0;
    let first = 0;
    let index = 0;
    for (let len = 1; len <= h.maxLen; len++) {
      code |= this.bits(1);
      const count = h.counts[len]!;
      if (code - first < count) return h.symbols[index + code - first]!;
      index += count;
      first = (first + count) << 1;
      code <<= 1;
    }
    throw new Corrupt('invalid Huffman code');
  }
}

let fixedLit: Huffman | undefined;
let fixedDist: Huffman | undefined;
function fixedCodes(): [Huffman, Huffman] {
  if (fixedLit === undefined || fixedDist === undefined) {
    const l = new Uint8Array(288);
    l.fill(8, 0, 144);
    l.fill(9, 144, 256);
    l.fill(7, 256, 280);
    l.fill(8, 280, 288);
    fixedLit = huffman(l);
    // 32 five-bit codes; symbols 30 and 31 are refused when read
    fixedDist = huffman(new Uint8Array(32).fill(5));
  }
  return [fixedLit, fixedDist];
}

function adler32(b: Uint8Array, n: number): number {
  let a = 1;
  let s = 0;
  for (let i = 0; i < n; ) {
    const stop = Math.min(n, i + 3800);
    for (; i < stop; i++) {
      a += b[i]!;
      s += a;
    }
    a %= 65521;
    s %= 65521;
  }
  return ((s << 16) | a) >>> 0;
}

/** Inflates one complete zlib stream that must fill exactly the whole input; undefined if invalid or larger than maxOutput. */
export function zlibInflateStrict(src: Uint8Array, maxOutput: number): Uint8Array | undefined {
  try {
    return inflate(src, maxOutput);
  } catch (e) {
    if (e instanceof Corrupt) return undefined;
    throw e;
  }
}

function inflate(src: Uint8Array, maxOutput: number): Uint8Array {
  if (src.length < 6) throw new Corrupt('short');
  const cmf = src[0]!;
  const flg = src[1]!;
  if ((cmf & 15) !== 8 || cmf >> 4 > 7 || ((cmf << 8) | flg) % 31 !== 0) throw new Corrupt('zlib header');
  if (flg & 0x20) throw new Corrupt('preset dictionary');
  const out = new Uint8Array(maxOutput);
  let o = 0;
  const r = new Reader(src, src.length);
  r.pos = 2;
  let last = 0;
  while (!last) {
    last = r.bits(1);
    const type = r.bits(2);
    if (type === 0) {
      r.align();
      if (r.pos + 4 > src.length) throw new Corrupt('stored header');
      const len = src[r.pos]! | (src[r.pos + 1]! << 8);
      const nlen = src[r.pos + 2]! | (src[r.pos + 3]! << 8);
      r.pos += 4;
      if ((len ^ 0xffff) !== nlen) throw new Corrupt('stored length');
      if (r.pos + len > src.length) throw new Corrupt('stored data');
      if (o + len > maxOutput) throw new Corrupt('output too large');
      out.set(src.subarray(r.pos, r.pos + len), o);
      o += len;
      r.pos += len;
      continue;
    }
    let lit: Huffman;
    let dist: Huffman;
    if (type === 1) {
      [lit, dist] = fixedCodes();
    } else if (type === 2) {
      const nlit = r.bits(5) + 257;
      const ndist = r.bits(5) + 1;
      const ncl = r.bits(4) + 4;
      if (nlit > 286 || ndist > 30) throw new Corrupt('code counts');
      const cl = new Uint8Array(19);
      for (let i = 0; i < ncl; i++) cl[CL_ORDER[i]!] = r.bits(3);
      const clh = huffman(cl);
      const lengths = new Uint8Array(nlit + ndist);
      for (let i = 0; i < nlit + ndist; ) {
        const sym = r.decode(clh);
        if (sym < 16) {
          lengths[i++] = sym;
          continue;
        }
        let rep: number;
        let val = 0;
        if (sym === 16) {
          if (i === 0) throw new Corrupt('repeat with no previous length');
          val = lengths[i - 1]!;
          rep = 3 + r.bits(2);
        } else if (sym === 17) rep = 3 + r.bits(3);
        else rep = 11 + r.bits(7);
        if (i + rep > nlit + ndist) throw new Corrupt('repeat overflow');
        lengths.fill(val, i, i + rep);
        i += rep;
      }
      lit = huffman(lengths.subarray(0, nlit));
      dist = huffman(lengths.subarray(nlit));
    } else {
      throw new Corrupt('reserved block type');
    }
    for (;;) {
      const sym = r.decode(lit);
      if (sym < 256) {
        if (o >= maxOutput) throw new Corrupt('output too large');
        out[o++] = sym;
      } else if (sym === 256) {
        break;
      } else {
        const li = sym - 257;
        if (li >= 29) throw new Corrupt('length symbol');
        const len = LEN_BASE[li]! + r.bits(LEN_EXTRA[li]!);
        const di = r.decode(dist);
        if (di >= 30) throw new Corrupt('distance symbol');
        const d = DIST_BASE[di]! + r.bits(DIST_EXTRA[di]!);
        if (d > o) throw new Corrupt('distance too far back');
        if (o + len > maxOutput) throw new Corrupt('output too large');
        for (let k = 0; k < len; k++, o++) out[o] = out[o - d]!;
      }
    }
  }
  r.align();
  if (r.pos + 4 !== src.length) throw new Corrupt(r.pos + 4 > src.length ? 'missing checksum' : 'data after the stream');
  const want = ((src[r.pos]! << 24) | (src[r.pos + 1]! << 16) | (src[r.pos + 2]! << 8) | src[r.pos + 3]!) >>> 0;
  if (adler32(out, o) !== want) throw new Corrupt('checksum');
  return out.subarray(0, o);
}
