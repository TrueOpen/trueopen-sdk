import { uint32BE, uint64BE } from '../codec/domain-hash';
import { sha256 } from '../codec/hash';
import { TrueOpenError } from '../errors/errors';

const enc = new TextEncoder();
const MAX_UINT64 = 0xffff_ffff_ffff_ffffn;

/** Default 2D Merkle-Sum Tree domain matching Go `dispatch.DomainMST2DV1`. */
export const DOMAIN_MST_2D_V1 = 'TRUEOPEN_MST_2D_V1' as const;

/** Global microbatch 2D MST domain matching Go `dispatch.DomainGlobalMicrobatchV1`. */
export const DOMAIN_GLOBAL_MICROBATCH_V1 = 'TRUEOPEN_GLOBAL_MICROBATCH_V1' as const;

const TAG_EMPTY = enc.encode('TRUEOPEN_MST2D_EMPTY_V1');
const TAG_LEAF = enc.encode('TRUEOPEN_MST2D_LEAF_V1');
const TAG_NODE = enc.encode('TRUEOPEN_MST2D_NODE_V1');

export interface MSTLeaf2DInput {
  /** 32-byte leaf payload hash (raw `Uint8Array` or 64-char / `0x`64-char hex). */
  readonly payloadHash: Uint8Array | string;
  readonly feeMicro: bigint | number;
  readonly auditWorkTokens: bigint | number;
}

export interface MSTLeaf2D {
  readonly payloadHash: Uint8Array;
  readonly feeMicro: bigint;
  readonly auditWorkTokens: bigint;
}

export interface MSTNode2D {
  readonly hash: Uint8Array;
  readonly feeMicro: bigint;
  readonly auditWorkTokens: bigint;
}

export interface MSTProofStep2D {
  readonly sibling: MSTNode2D;
  /** `true` if `sibling` is the right child (current node is left child). */
  readonly isRight: boolean;
}

export interface MSTWorkSelection2D {
  readonly index: bigint;
  readonly leaf: MSTLeaf2D;
  readonly proof: readonly MSTProofStep2D[];
  readonly localWorkOffset: bigint;
}

function toU64(field: string, v: bigint | number): bigint {
  let out: bigint;
  if (typeof v === 'bigint') {
    out = v;
  } else if (typeof v === 'number' && Number.isInteger(v) && v >= 0) {
    out = BigInt(v);
  } else {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_MST2D_INVALID', `${field} must be a non-negative integer`);
  }
  if (out < 0n || out > MAX_UINT64) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_MST2D_OVERFLOW', `${field} exceeds uint64 maximum`);
  }
  return out;
}

export function checkedAddU64(a: bigint, b: bigint): bigint {
  if (a < 0n || b < 0n || a > MAX_UINT64 - b) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_MST2D_OVERFLOW', 'dispatch: 2d mst sum overflow');
  }
  return a + b;
}

function normalizePayloadHash32(value: Uint8Array | string): Uint8Array {
  if (value instanceof Uint8Array) {
    if (value.length !== 32) {
      throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_MST2D_INVALID', `payloadHash must be 32 bytes, got ${value.length}`);
    }
    return new Uint8Array(value);
  }
  const clean = value.startsWith('0x') || value.startsWith('0X') ? value.slice(2) : value;
  if (!/^[0-9a-fA-F]{64}$/.test(clean)) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_MST2D_INVALID', 'payloadHash must be a 32-byte hex string');
  }
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function assertValidMST2DDimensions(feeMicro: bigint, auditWorkTokens: bigint): void {
  if (feeMicro > 0n && auditWorkTokens === 0n) {
    throw new TrueOpenError(
      'SDK_LOCAL',
      'SDK_LOCAL_MST2D_ZERO_WORK_PAID_LEAF',
      'dispatch: mst2d leaf has positive fee with zero audit work',
    );
  }
}

function normalizeLeaf(input: MSTLeaf2DInput): MSTLeaf2D {
  const feeMicro = toU64('feeMicro', input.feeMicro);
  const auditWorkTokens = toU64('auditWorkTokens', input.auditWorkTokens);
  assertValidMST2DDimensions(feeMicro, auditWorkTokens);
  return {
    payloadHash: normalizePayloadHash32(input.payloadHash),
    feeMicro,
    auditWorkTokens,
  };
}

/**
 * Matches Go `dispatch.treeDomain(domain)` in `wire/dispatch/merkle.go`:
 * `4-byte big-endian uint32(len(domainBytes)) || domainBytes`.
 */
function treeDomainBytes(domain: string): Uint8Array {
  const raw = enc.encode(domain === '' ? DOMAIN_MST_2D_V1 : domain);
  const out = new Uint8Array(4 + raw.length);
  out.set(uint32BE(raw.length), 0);
  out.set(raw, 4);
  return out;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

/** Computes a single 2D MST leaf node matching Go `mst2DLeafNode`. */
export function mst2DLeafNode(leafInput: MSTLeaf2DInput, domain: string = DOMAIN_MST_2D_V1): MSTNode2D {
  const leaf = normalizeLeaf(leafInput);
  const framed = treeDomainBytes(domain);
  const buf = new Uint8Array(TAG_LEAF.length + framed.length + 32 + 8 + 8);
  let off = 0;
  buf.set(TAG_LEAF, off);
  off += TAG_LEAF.length;
  buf.set(framed, off);
  off += framed.length;
  buf.set(leaf.payloadHash, off);
  off += 32;
  buf.set(uint64BE(leaf.feeMicro), off);
  off += 8;
  buf.set(uint64BE(leaf.auditWorkTokens), off);
  return {
    hash: sha256(buf),
    feeMicro: leaf.feeMicro,
    auditWorkTokens: leaf.auditWorkTokens,
  };
}

/** Computes a 2D MST internal parent node matching Go `mst2DParentNode` with overflow-checked `u64` sums. */
export function mst2DParentNode(left: MSTNode2D, right: MSTNode2D, domain: string = DOMAIN_MST_2D_V1): MSTNode2D {
  if (left.hash.length !== 32 || right.hash.length !== 32) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_MST2D_INVALID', 'MSTNode2D hash must be 32 bytes');
  }
  assertValidMST2DDimensions(left.feeMicro, left.auditWorkTokens);
  assertValidMST2DDimensions(right.feeMicro, right.auditWorkTokens);
  const feeSum = checkedAddU64(left.feeMicro, right.feeMicro);
  const workSum = checkedAddU64(left.auditWorkTokens, right.auditWorkTokens);
  const framed = treeDomainBytes(domain);

  const buf = new Uint8Array(TAG_NODE.length + framed.length + 32 + 8 + 8 + 32 + 8 + 8);
  let off = 0;
  buf.set(TAG_NODE, off);
  off += TAG_NODE.length;
  buf.set(framed, off);
  off += framed.length;
  buf.set(left.hash, off);
  off += 32;
  buf.set(uint64BE(left.feeMicro), off);
  off += 8;
  buf.set(uint64BE(left.auditWorkTokens), off);
  off += 8;
  buf.set(right.hash, off);
  off += 32;
  buf.set(uint64BE(right.feeMicro), off);
  off += 8;
  buf.set(uint64BE(right.auditWorkTokens), off);

  return {
    hash: sha256(buf),
    feeMicro: feeSum,
    auditWorkTokens: workSum,
  };
}

/**
 * Constructs the canonical 2D `(fee_micro, audit_work_tokens)` Merkle-Sum Tree root
 * with odd-node promotion (never duplicating odd leaves!) and overflow-checked 64-bit sums,
 * byte-for-byte identical to Go `dispatch.BuildMST2D`.
 */
export function buildMST2D(leavesInput: readonly MSTLeaf2DInput[], domain: string = DOMAIN_MST_2D_V1): MSTNode2D {
  const resolvedDomain = domain === '' ? DOMAIN_MST_2D_V1 : domain;
  if (leavesInput.length === 0) {
    const framed = treeDomainBytes(resolvedDomain);
    const buf = new Uint8Array(TAG_EMPTY.length + framed.length);
    buf.set(TAG_EMPTY, 0);
    buf.set(framed, TAG_EMPTY.length);
    return {
      hash: sha256(buf),
      feeMicro: 0n,
      auditWorkTokens: 0n,
    };
  }
  let level: MSTNode2D[] = leavesInput.map((l) => mst2DLeafNode(l, resolvedDomain));
  while (level.length > 1) {
    const next: MSTNode2D[] = [];
    for (let i = 0; i < level.length; i += 2) {
      if (i + 1 === level.length) {
        next.push(level[i]!);
      } else {
        next.push(mst2DParentNode(level[i]!, level[i + 1]!, resolvedDomain));
      }
    }
    level = next;
  }
  return level[0]!;
}

/**
 * Generates the minimal 2D Merkle-Sum Tree inclusion and sum-conservation proof for `leaves[index]`,
 * byte-for-byte identical to Go `dispatch.ProveMST2D`.
 */
export function proveMST2D(
  leavesInput: readonly MSTLeaf2DInput[],
  index: bigint | number,
  domain: string = DOMAIN_MST_2D_V1,
): MSTProofStep2D[] {
  const resolvedDomain = domain === '' ? DOMAIN_MST_2D_V1 : domain;
  const idx = toU64('index', index);
  if (leavesInput.length === 0 || idx >= BigInt(leavesInput.length)) {
    throw new TrueOpenError(
      'SDK_LOCAL',
      'SDK_LOCAL_MST2D_INVALID',
      `invalid mst2d leaf index ${idx} (len=${leavesInput.length})`,
    );
  }
  let level: MSTNode2D[] = leavesInput.map((l) => mst2DLeafNode(l, resolvedDomain));
  let pos = Number(idx);
  const proof: MSTProofStep2D[] = [];
  while (level.length > 1) {
    const other = pos ^ 1;
    if (other < level.length) {
      proof.push({
        sibling: level[other]!,
        isRight: (pos & 1) === 0,
      });
    }
    const next: MSTNode2D[] = [];
    for (let i = 0; i < level.length; i += 2) {
      if (i + 1 === level.length) {
        next.push(level[i]!);
      } else {
        next.push(mst2DParentNode(level[i]!, level[i + 1]!, resolvedDomain));
      }
    }
    level = next;
    pos = Math.floor(pos / 2);
  }
  return proof;
}

/**
 * Verifies a 2D MST inclusion proof, sum conservation, and exact tree shape,
 * returning `{ valid, workBefore }` matching Go `dispatch.VerifyMST2DProof`.
 */
export function verifyMST2DProof(params: {
  readonly root: MSTNode2D;
  readonly leaf: MSTLeaf2DInput;
  readonly index: bigint | number;
  readonly count: bigint | number;
  readonly proof: readonly MSTProofStep2D[];
  readonly domain?: string;
}): { readonly valid: boolean; readonly workBefore: bigint } {
  const resolvedDomain = !params.domain || params.domain === '' ? DOMAIN_MST_2D_V1 : params.domain;
  let index: bigint;
  let count: bigint;
  let cur: MSTNode2D;
  try {
    index = toU64('index', params.index);
    count = toU64('count', params.count);
    cur = mst2DLeafNode(params.leaf, resolvedDomain);
  } catch {
    return { valid: false, workBefore: 0n };
  }
  if (
    count === 0n ||
    index >= count ||
    params.root.hash.length !== 32 ||
    (params.root.feeMicro > 0n && params.root.auditWorkTokens === 0n)
  ) {
    return { valid: false, workBefore: 0n };
  }

  let used = 0;
  let workBefore = 0n;
  try {
    while (count > 1n) {
      if ((index ^ 1n) < count) {
        if (used >= params.proof.length) return { valid: false, workBefore: 0n };
        const step = params.proof[used]!;
        used++;
        const expectRight = (index & 1n) === 0n;
        if (step.isRight !== expectRight) return { valid: false, workBefore: 0n };
        if (expectRight) {
          cur = mst2DParentNode(cur, step.sibling, resolvedDomain);
        } else {
          workBefore = checkedAddU64(workBefore, step.sibling.auditWorkTokens);
          cur = mst2DParentNode(step.sibling, cur, resolvedDomain);
        }
      }
      index = index / 2n;
      count = count / 2n + (count % 2n);
    }
  } catch {
    return { valid: false, workBefore: 0n };
  }

  if (used !== params.proof.length) {
    return { valid: false, workBefore: 0n };
  }
  const valid =
    bytesEqual(cur.hash, params.root.hash) &&
    cur.feeMicro === params.root.feeMicro &&
    cur.auditWorkTokens === params.root.auditWorkTokens;
  return { valid, workBefore: valid ? workBefore : 0n };
}

/**
 * Selects the unique leaf covering `targetWorkOffset` in `[0, root.auditWorkTokens)`
 * weighted proportionally by `audit_work_tokens`, matching Go `dispatch.SelectMST2DByWorkOffset`.
 */
export function selectMST2DByWorkOffset(
  leavesInput: readonly MSTLeaf2DInput[],
  targetWorkOffset: bigint | number,
  domain: string = DOMAIN_MST_2D_V1,
): MSTWorkSelection2D {
  const resolvedDomain = domain === '' ? DOMAIN_MST_2D_V1 : domain;
  const target = toU64('targetWorkOffset', targetWorkOffset);
  const leaves = leavesInput.map(normalizeLeaf);
  let cum = 0n;
  for (let i = 0; i < leaves.length; i++) {
    const leaf = leaves[i]!;
    if (leaf.auditWorkTokens === 0n) continue;
    const end = checkedAddU64(cum, leaf.auditWorkTokens);
    if (target < end) {
      const proof = proveMST2D(leaves, BigInt(i), resolvedDomain);
      return {
        index: BigInt(i),
        leaf,
        proof,
        localWorkOffset: target - cum,
      };
    }
    cum = end;
  }
  throw new TrueOpenError(
    'SDK_LOCAL',
    'SDK_LOCAL_MST2D_OFFSET_OUT_OF_RANGE',
    `work offset ${target} out of range (total=${cum})`,
  );
}

/**
 * Cryptographically verifies that `leaf` is the exact leaf selected by `targetWorkOffset`
 * under `root`, matching Go `dispatch.VerifyMST2DWorkSelectionProof` byte-for-byte.
 */
export function verifyMST2DWorkSelectionProof(params: {
  readonly root: MSTNode2D;
  readonly leaf: MSTLeaf2DInput;
  readonly index: bigint | number;
  readonly count: bigint | number;
  readonly targetWorkOffset: bigint | number;
  readonly proof: readonly MSTProofStep2D[];
  readonly domain?: string;
}): { readonly valid: boolean; readonly localWorkOffset: bigint } {
  let leaf: MSTLeaf2D;
  let target: bigint;
  try {
    leaf = normalizeLeaf(params.leaf);
    target = toU64('targetWorkOffset', params.targetWorkOffset);
  } catch {
    return { valid: false, localWorkOffset: 0n };
  }
  if (leaf.auditWorkTokens === 0n || target >= params.root.auditWorkTokens) {
    return { valid: false, localWorkOffset: 0n };
  }
  const { valid, workBefore } = verifyMST2DProof(params);
  if (!valid) return { valid: false, localWorkOffset: 0n };
  let workAfter: bigint;
  try {
    workAfter = checkedAddU64(workBefore, leaf.auditWorkTokens);
  } catch {
    return { valid: false, localWorkOffset: 0n };
  }
  if (target < workBefore || target >= workAfter) {
    return { valid: false, localWorkOffset: 0n };
  }
  return { valid: true, localWorkOffset: target - workBefore };
}

/**
 * Enforces the 1:1 billing conservation invariant `newCumulativeFeeMicro - prevSettledFeeMicro === epochMSTTotalFeeMicro`
 * matching Go `dispatch.AssertVoucherMSTConservation`.
 */
export function assertVoucherMSTConservation(
  prevSettledFeeMicro: bigint | number,
  newCumulativeFeeMicro: bigint | number,
  epochMSTTotalFeeMicro: bigint | number,
): void {
  const prev = toU64('prevSettledFeeMicro', prevSettledFeeMicro);
  const next = toU64('newCumulativeFeeMicro', newCumulativeFeeMicro);
  const mstTotal = toU64('epochMSTTotalFeeMicro', epochMSTTotalFeeMicro);
  if (next < prev || next - prev !== mstTotal) {
    throw new TrueOpenError(
      'SDK_LOCAL',
      'SDK_LOCAL_VOUCHER_CONSERVATION_MISMATCH',
      `voucher fee delta ${next - prev} does not match 2d mst total fee ${mstTotal}`,
    );
  }
}
