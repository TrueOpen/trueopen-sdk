import { canonicalAccountAddressBytes } from '../codec/address';
import { sha256 } from '../codec/hash';
import { TrueOpenError } from '../errors/errors';
import { bytesEqual } from '../util/bytes';
import {
  BN254_FR_MODULUS,
  SHIELD_FIELD_BYTES,
  addressToFrBytes,
  bytesToCanonicalFr,
  frToBytes32,
  isZero32,
  validateCanonicalFrBytes,
} from './poseidon';
import {
  SHIELD_MAX_LEAVES,
  SHIELD_MERKLE_DEPTH,
  SHIELD_PROOF_BYTES,
  deriveNullifier,
  deriveShieldKeys,
  generateNoteRandomness,
} from './notes';
import { assertProductionShieldArtifact } from './artifact-guard';
import type { AssertProductionShieldArtifactOptions } from './artifact-guard';

/** BN254 base field prime p. */
export const BN254_FP_MODULUS =
  21888242871839275222246405745257275088696311157297823662689037894645226208583n;

/** Universal ShieldJoinSplitV2 circuit constants (SHIELD_OPT_V2_SPEC Section 1 & 2). */
export const SHIELD_V2_INPUT_COUNT = 2;
export const SHIELD_V2_OUTPUT_COUNT = 2;
export const SHIELD_V2_PUBLIC_INPUT_COUNT = 10;

export const SHIELD_V2_ACTION_KIND = {
  CREATE_SESSION: 1,
  DEPOSIT_SESSION: 2,
  MERGE_SPLIT: 3,
  WITHDRAW: 4,
} as const;

export type ShieldV2ActionKind = (typeof SHIELD_V2_ACTION_KIND)[keyof typeof SHIELD_V2_ACTION_KIND];

const BN254_FP_HALF = (BN254_FP_MODULUS - 1n) >> 1n;
const COMPRESSED_SMALLEST = 0x80; // 0b10 << 6
const COMPRESSED_LARGEST = 0xc0; // 0b11 << 6

const U64_MAX = (1n << 64n) - 1n;
const DECIMAL = /^(0|[1-9][0-9]*)$/;
const ZERO32 = new Uint8Array(SHIELD_FIELD_BYTES);
const ZERO_PATH_32: readonly Uint8Array[] = Array.from({ length: SHIELD_MERKLE_DEPTH }, () => ZERO32);

export type ShieldCircuitWitness = Record<string, string | string[] | string[][]>;

export interface SnarkjsGroth16Proof {
  readonly pi_a: readonly string[];
  readonly pi_b: readonly (readonly string[])[];
  readonly pi_c: readonly string[];
  readonly protocol?: string;
  readonly curve?: string;
}

export interface SnarkjsVerifyingKey {
  readonly protocol?: string;
  readonly curve?: string;
  readonly nPublic?: number;
  readonly vk_alpha_1: readonly string[];
  readonly vk_beta_2: readonly (readonly string[])[];
  readonly vk_gamma_2: readonly (readonly string[])[];
  readonly vk_delta_2: readonly (readonly string[])[];
  readonly IC: readonly (readonly string[])[];
}

export interface SnarkjsGroth16Prover {
  fullProve(
    input: ShieldCircuitWitness,
    wasmFile: string | Uint8Array,
    zkeyFile: string | Uint8Array,
  ): Promise<{ proof: SnarkjsGroth16Proof; publicSignals: string[] }>;
}

export interface ShieldProofResult {
  /** Canonical 128-byte compressed BN254 Groth16 proof ready for x/shield and ShieldRelayService. */
  readonly proof: Uint8Array;
  /** Decimal public signals emitted by the circuit in exact x/shield public input order. */
  readonly publicSignals: readonly string[];
  /** Original snarkjs Groth16 proof JSON object. */
  readonly rawProof: SnarkjsGroth16Proof;
}

export type ShieldFastProverBackend = 'rapidsnark' | 'worker_thread' | 'snarkjs';

export interface ShieldFastProofResult extends ShieldProofResult {
  /** Backend that generated the proof (`rapidsnark`, `worker_thread`, or `snarkjs`). */
  readonly backend: ShieldFastProverBackend;
  /** Wall-clock proving duration in milliseconds. */
  readonly durationMs: number;
}

export interface ProveShieldFastOptions {
  /**
   * Optional target chain ID (`'trueopen-1'`, `'trueopen-mainnet-1'`, `'trueopen-localnet-1'`, ...).
   * When set to a mainnet chain ID (or when `allowDevArtifacts === false`), refuses to prove with
   * known repository dev `.zkey` artifacts (`SHIELD_DEV_ARTIFACT_FORBIDDEN`).
   */
  readonly chainId?: string;
  /** Explicit override for the mainnet dev-artifact guard (default `undefined`). */
  readonly allowDevArtifacts?: boolean;
  /**
   * Optional path to native `rapidsnark` (or compatible `<zkey> <wtns> <proof.json> <public.json>`) binary.
   * Defaults to `process.env.RAPIDSNARK_BIN` when running on Node.
   */
  readonly rapidsnarkBin?: string;
  /**
   * Run snarkjs proving inside a dedicated Node `worker_threads` worker so proving does not block
   * the main event loop and concurrent proofs execute in parallel across CPU cores. Defaults to `true`
   * when running on Node unless a custom in-memory `prover` object is provided.
   */
  readonly useWorkerThread?: boolean;
  /**
   * When `true` (default), automatically falls back from `rapidsnark` -> `worker_thread` -> `snarkjs.groth16.fullProve`
   * if the preferred backend binary/module is unavailable or fails to spawn.
   */
  readonly allowFallback?: boolean;
  /** Optional explicit snarkjs module entry path for worker thread resolution. */
  readonly snarkjsPath?: string;
  /** Optional custom snarkjs-compatible prover for fallback or browser usage. */
  readonly prover?: SnarkjsGroth16Prover;
  /** Optional custom witness calculator (`(input, wasmFile, wtnsPath) => Promise<void>`) for rapidsnark mode. */
  readonly wtnsCalculate?: (
    input: ShieldCircuitWitness,
    wasmFile: string | Uint8Array,
    wtnsFileName: string,
  ) => Promise<void>;
  /** Subprocess timeout in milliseconds for native `rapidsnark` execution (default 60,000 ms). */
  readonly timeoutMs?: number;
}

function invalidGroth16(why: string): TrueOpenError {
  return new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SHIELD_INVALID', `shield groth16: ${why}`);
}

function parseFp(label: string, raw: string | undefined): bigint {
  if (typeof raw !== 'string' || raw.length === 0) {
    throw invalidGroth16(`${label} must be a non-empty decimal string`);
  }
  if (!DECIMAL.test(raw)) {
    throw invalidGroth16(`${label} must be canonical unsigned decimal, got ${JSON.stringify(raw)}`);
  }
  const v = BigInt(raw);
  if (v >= BN254_FP_MODULUS) {
    throw invalidGroth16(`${label} exceeds BN254 Fp modulus`);
  }
  return v;
}

function fpToBytes32BE(v: bigint): Uint8Array {
  const out = new Uint8Array(SHIELD_FIELD_BYTES);
  let cur = v;
  for (let i = SHIELD_FIELD_BYTES - 1; i >= 0; i--) {
    out[i] = Number(cur & 0xffn);
    cur >>= 8n;
  }
  return out;
}

function fpIsLargest(y: bigint): boolean {
  return y > BN254_FP_HALF;
}

function fp2IsLargest(a0: bigint, a1: bigint): boolean {
  if (a1 === 0n) {
    return fpIsLargest(a0);
  }
  return fpIsLargest(a1);
}

function parseG1Affine(label: string, pt: readonly string[]): { x: bigint; y: bigint } {
  if (!Array.isArray(pt) || pt.length < 2) {
    throw invalidGroth16(`${label} must have at least 2 coordinates`);
  }
  if (pt.length >= 3 && pt[2] !== '1') {
    throw invalidGroth16(`${label} projective Z must be "1" (affine), got ${JSON.stringify(pt[2])}`);
  }
  const x = parseFp(`${label}.x`, pt[0]);
  const y = parseFp(`${label}.y`, pt[1]);
  if (x === 0n && y === 0n) {
    throw invalidGroth16(`${label} must not be point at infinity`);
  }
  return { x, y };
}

function parseG2Affine(
  label: string,
  pt: readonly (readonly string[])[],
): { xA0: bigint; xA1: bigint; yA0: bigint; yA1: bigint } {
  if (!Array.isArray(pt) || pt.length < 2) {
    throw invalidGroth16(`${label} must have at least 2 Fp2 coordinates`);
  }
  const xPair = pt[0];
  const yPair = pt[1];
  if (!Array.isArray(xPair) || xPair.length !== 2 || !Array.isArray(yPair) || yPair.length !== 2) {
    throw invalidGroth16(`${label} Fp2 coordinates must each have 2 elements`);
  }
  if (pt.length >= 3) {
    const zPair = pt[2];
    if (!Array.isArray(zPair) || zPair.length !== 2 || zPair[0] !== '1' || zPair[1] !== '0') {
      throw invalidGroth16(`${label} projective Z must be ["1","0"] (affine)`);
    }
  }
  const xA0 = parseFp(`${label}.x.c0`, xPair[0]);
  const xA1 = parseFp(`${label}.x.c1`, xPair[1]);
  const yA0 = parseFp(`${label}.y.c0`, yPair[0]);
  const yA1 = parseFp(`${label}.y.c1`, yPair[1]);
  if (xA0 === 0n && xA1 === 0n && yA0 === 0n && yA1 === 0n) {
    throw invalidGroth16(`${label} must not be point at infinity`);
  }
  return { xA0, xA1, yA0, yA1 };
}

function encodeCompressedG1(label: string, pt: readonly string[]): Uint8Array {
  const { x, y } = parseG1Affine(label, pt);
  const out = fpToBytes32BE(x);
  out[0] = (out[0]! & 0x3f) | (fpIsLargest(y) ? COMPRESSED_LARGEST : COMPRESSED_SMALLEST);
  return out;
}

function encodeCompressedG2(label: string, pt: readonly (readonly string[])[]): Uint8Array {
  const { xA0, xA1, yA0, yA1 } = parseG2Affine(label, pt);
  // gnark-crypto BN254 G2 serialization order is X.A1 || X.A0 (imaginary first, big-endian).
  const out = new Uint8Array(64);
  out.set(fpToBytes32BE(xA1), 0);
  out.set(fpToBytes32BE(xA0), 32);
  out[0] = (out[0]! & 0x3f) | (fp2IsLargest(yA0, yA1) ? COMPRESSED_LARGEST : COMPRESSED_SMALLEST);
  return out;
}

function encodeUncompressedG1(label: string, pt: readonly string[]): Uint8Array {
  const { x, y } = parseG1Affine(label, pt);
  const out = new Uint8Array(64);
  out.set(fpToBytes32BE(x), 0);
  out.set(fpToBytes32BE(y), 32);
  return out;
}

function encodeUncompressedG2(label: string, pt: readonly (readonly string[])[]): Uint8Array {
  const { xA0, xA1, yA0, yA1 } = parseG2Affine(label, pt);
  // gnark-crypto BN254 G2 RawBytes order: X.A1 || X.A0 || Y.A1 || Y.A0.
  const out = new Uint8Array(128);
  out.set(fpToBytes32BE(xA1), 0);
  out.set(fpToBytes32BE(xA0), 32);
  out.set(fpToBytes32BE(yA1), 64);
  out.set(fpToBytes32BE(yA0), 96);
  return out;
}

/**
 * Encodes a snarkjs BN254 Groth16 proof JSON into the canonical 128-byte compressed
 * gnark-crypto format (`A (32B G1) || B (64B G2) || C (32B G1)`) accepted by x/shield.
 */
export function encodeSnarkjsProofToGnark128(proof: SnarkjsGroth16Proof): Uint8Array {
  if (proof.protocol && proof.protocol !== 'groth16') {
    throw invalidGroth16(`unsupported protocol ${JSON.stringify(proof.protocol)}`);
  }
  if (proof.curve && proof.curve !== 'bn128') {
    throw invalidGroth16(`unsupported curve ${JSON.stringify(proof.curve)}`);
  }
  const a = encodeCompressedG1('pi_a', proof.pi_a);
  const b = encodeCompressedG2('pi_b', proof.pi_b);
  const c = encodeCompressedG1('pi_c', proof.pi_c);
  const out = new Uint8Array(SHIELD_PROOF_BYTES);
  out.set(a, 0);
  out.set(b, 32);
  out.set(c, 96);
  return out;
}

/**
 * Encodes a snarkjs BN254 Groth16 verifying key JSON into the canonical gnark-crypto binary
 * format (`Alpha (64B) || Beta (128B) || Gamma (128B) || Delta (128B) || u32_be(len(IC)) || IC[0..n-1]`)
 * accepted by x/shield `UnmarshalVK` and `ShieldCircuitRecordV1.verifying_key`.
 */
export function encodeSnarkjsVkToGnarkBytes(
  vk: SnarkjsVerifyingKey,
  artifactGuardOpts?: AssertProductionShieldArtifactOptions,
): {
  readonly verifyingKey: Uint8Array;
  readonly verifyingKeyHash: Uint8Array;
  readonly publicInputCount: number;
} {
  if (vk.protocol && vk.protocol !== 'groth16') {
    throw invalidGroth16(`unsupported VK protocol ${JSON.stringify(vk.protocol)}`);
  }
  if (vk.curve && vk.curve !== 'bn128') {
    throw invalidGroth16(`unsupported VK curve ${JSON.stringify(vk.curve)}`);
  }
  if (!Array.isArray(vk.IC) || vk.IC.length === 0) {
    throw invalidGroth16('VK IC must be non-empty');
  }
  if (vk.nPublic !== undefined && vk.IC.length !== vk.nPublic + 1) {
    throw invalidGroth16(`VK IC length ${vk.IC.length} does not equal nPublic + 1 (${vk.nPublic + 1})`);
  }

  const alpha = encodeUncompressedG1('vk_alpha_1', vk.vk_alpha_1);
  const beta = encodeUncompressedG2('vk_beta_2', vk.vk_beta_2);
  const gamma = encodeUncompressedG2('vk_gamma_2', vk.vk_gamma_2);
  const delta = encodeUncompressedG2('vk_delta_2', vk.vk_delta_2);
  const icBytes = vk.IC.map((pt, i) => encodeUncompressedG1(`IC[${i}]`, pt));

  const total = 64 + 128 * 3 + 4 + icBytes.length * 64;
  const out = new Uint8Array(total);
  let offset = 0;
  out.set(alpha, offset);
  offset += 64;
  out.set(beta, offset);
  offset += 128;
  out.set(gamma, offset);
  offset += 128;
  out.set(delta, offset);
  offset += 128;
  new DataView(out.buffer, out.byteOffset, out.byteLength).setUint32(offset, icBytes.length, false);
  offset += 4;
  for (const pt of icBytes) {
    out.set(pt, offset);
    offset += 64;
  }

  const verifyingKeyHash = sha256(out);
  if (artifactGuardOpts !== undefined) {
    assertProductionShieldArtifact(out, artifactGuardOpts);
  }
  return {
    verifyingKey: out,
    verifyingKeyHash,
    publicInputCount: icBytes.length - 1,
  };
}

function frBytesToDecimal(_label: string, b: Uint8Array): string {
  validateCanonicalFrBytes(b);
  return bytesToCanonicalFr(b).toString(10);
}

function nonzeroFrBytesToDecimal(label: string, b: Uint8Array): string {
  validateCanonicalFrBytes(b);
  if (isZero32(b)) {
    throw invalidGroth16(`${label} must be nonzero`);
  }
  return bytesToCanonicalFr(b).toString(10);
}

function leafIndexToDecimal(label: string, value: bigint | number | string): string {
  const dec = u64ToDecimal(label, value);
  if (BigInt(dec) >= SHIELD_MAX_LEAVES) {
    throw invalidGroth16(`${label} must be < ${SHIELD_MAX_LEAVES.toString(10)}`);
  }
  return dec;
}

function u64ToDecimal(label: string, value: bigint | number | string): string {
  let v: bigint;
  if (typeof value === 'bigint') {
    v = value;
  } else if (typeof value === 'number') {
    if (!Number.isSafeInteger(value) || value < 0) {
      throw invalidGroth16(`${label} must be a non-negative safe integer`);
    }
    v = BigInt(value);
  } else {
    if (!DECIMAL.test(value)) {
      throw invalidGroth16(`${label} must be canonical unsigned decimal`);
    }
    v = BigInt(value);
  }
  if (v < 0n || v > U64_MAX) {
    throw invalidGroth16(`${label} out of uint64 range`);
  }
  return v.toString(10);
}

function addressToDecimal(value: string | Uint8Array, field = 'deposit_address'): string {
  const raw20 = value instanceof Uint8Array ? value : canonicalAccountAddressBytes(field, value);
  const fr = addressToFrBytes(raw20);
  return bytesToCanonicalFr(fr).toString(10);
}

export interface ShieldWitnessInputNote {
  readonly amount: bigint | string;
  readonly rho: Uint8Array;
  readonly salt?: Uint8Array;
  readonly leafIndex: bigint | number | string;
  readonly pathElements: readonly Uint8Array[];
  readonly nullifier: Uint8Array;
}

export interface ShieldWitnessOutputNote {
  readonly amount: bigint | string;
  readonly rho: Uint8Array;
  readonly commitment: Uint8Array;
}

function encodeInputNotes(notes: readonly ShieldWitnessInputNote[]): {
  nullifiers: string[];
  in_amount: string[];
  in_rho: string[];
  in_salt: string[];
  in_leaf_index: string[];
  in_path_elements: string[][];
} {
  if (notes.length === 0) {
    throw invalidGroth16('at least one input note is required');
  }
  const nullifiers: string[] = [];
  const in_amount: string[] = [];
  const in_rho: string[] = [];
  const in_salt: string[] = [];
  const in_leaf_index: string[] = [];
  const in_path_elements: string[][] = [];
  for (let i = 0; i < notes.length; i++) {
    const n = notes[i]!;
    if (n.pathElements.length !== SHIELD_MERKLE_DEPTH) {
      throw invalidGroth16(`input[${i}].pathElements must have length ${SHIELD_MERKLE_DEPTH}`);
    }
    nullifiers.push(frBytesToDecimal(`input[${i}].nullifier`, n.nullifier));
    in_amount.push(u64ToDecimal(`input[${i}].amount`, n.amount));
    in_rho.push(frBytesToDecimal(`input[${i}].rho`, n.rho));
    in_salt.push(n.salt ? frBytesToDecimal(`input[${i}].salt`, n.salt) : '0');
    in_leaf_index.push(leafIndexToDecimal(`input[${i}].leafIndex`, n.leafIndex));
    in_path_elements.push(n.pathElements.map((el, d) => frBytesToDecimal(`input[${i}].path[${d}]`, el)));
  }
  return { nullifiers, in_amount, in_rho, in_salt, in_leaf_index, in_path_elements };
}

export interface CreateSessionWitnessParams {
  readonly sk: Uint8Array;
  readonly depositAddress: string | Uint8Array;
  readonly merkleRoot: Uint8Array;
  readonly inputs: readonly ShieldWitnessInputNote[];
  readonly initialDeposit: bigint | string;
  readonly adminReserve: bigint | string;
  readonly relayFee: bigint | string;
  readonly changeAmount: bigint | string;
  readonly changeRho: Uint8Array;
  readonly changeCommitment: Uint8Array;
  readonly refundRho: Uint8Array;
  readonly refundOwnerBinding: Uint8Array;
  readonly bindingHashFr: Uint8Array;
}

/** Builds the Circom witness input object for V1 `CreateShieldedSession`. */
export function buildCreateSessionWitness(params: CreateSessionWitnessParams): ShieldCircuitWitness {
  const ins = encodeInputNotes(params.inputs);
  return {
    merkle_root: frBytesToDecimal('merkleRoot', params.merkleRoot),
    nullifiers: ins.nullifiers,
    initial_deposit: u64ToDecimal('initialDeposit', params.initialDeposit),
    admin_reserve: u64ToDecimal('adminReserve', params.adminReserve),
    relay_fee: u64ToDecimal('relayFee', params.relayFee),
    change_commitment: frBytesToDecimal('changeCommitment', params.changeCommitment),
    refund_owner_binding: frBytesToDecimal('refundOwnerBinding', params.refundOwnerBinding),
    binding_hash_fr: frBytesToDecimal('bindingHashFr', params.bindingHashFr),
    sk: nonzeroFrBytesToDecimal('sk', params.sk),
    deposit_addr: addressToDecimal(params.depositAddress),
    in_amount: ins.in_amount,
    in_rho: ins.in_rho,
    in_salt: ins.in_salt,
    in_leaf_index: ins.in_leaf_index,
    in_path_elements: ins.in_path_elements,
    change_amount: u64ToDecimal('changeAmount', params.changeAmount),
    change_rho: frBytesToDecimal('changeRho', params.changeRho),
    refund_rho: frBytesToDecimal('refundRho', params.refundRho),
  };
}

export interface DepositSessionWitnessParams {
  readonly sk: Uint8Array;
  readonly depositAddress: string | Uint8Array;
  readonly merkleRoot: Uint8Array;
  readonly inputs: readonly ShieldWitnessInputNote[];
  readonly depositAmount: bigint | string;
  readonly relayFee: bigint | string;
  readonly changeAmount: bigint | string;
  readonly changeRho: Uint8Array;
  readonly changeCommitment: Uint8Array;
  readonly refundRho: Uint8Array;
  readonly refundOwnerBinding: Uint8Array;
  readonly bindingHashFr: Uint8Array;
}

/** Builds the Circom witness input object for V1 `DepositShieldedSession`. */
export function buildDepositSessionWitness(params: DepositSessionWitnessParams): ShieldCircuitWitness {
  const ins = encodeInputNotes(params.inputs);
  return {
    merkle_root: frBytesToDecimal('merkleRoot', params.merkleRoot),
    nullifiers: ins.nullifiers,
    deposit_amount: u64ToDecimal('depositAmount', params.depositAmount),
    relay_fee: u64ToDecimal('relayFee', params.relayFee),
    change_commitment: frBytesToDecimal('changeCommitment', params.changeCommitment),
    refund_owner_binding: frBytesToDecimal('refundOwnerBinding', params.refundOwnerBinding),
    binding_hash_fr: frBytesToDecimal('bindingHashFr', params.bindingHashFr),
    sk: nonzeroFrBytesToDecimal('sk', params.sk),
    deposit_addr: addressToDecimal(params.depositAddress),
    in_amount: ins.in_amount,
    in_rho: ins.in_rho,
    in_salt: ins.in_salt,
    in_leaf_index: ins.in_leaf_index,
    in_path_elements: ins.in_path_elements,
    change_amount: u64ToDecimal('changeAmount', params.changeAmount),
    change_rho: frBytesToDecimal('changeRho', params.changeRho),
    refund_rho: frBytesToDecimal('refundRho', params.refundRho),
  };
}

export interface MergeSplitWitnessParams {
  readonly sk: Uint8Array;
  readonly depositAddress: string | Uint8Array;
  readonly merkleRoot: Uint8Array;
  readonly inputs: readonly ShieldWitnessInputNote[];
  readonly outputs: readonly ShieldWitnessOutputNote[];
  readonly relayFee: bigint | string;
  readonly bindingHashFr: Uint8Array;
}

/** Builds the Circom witness input object for V1 `MergeSplitShield`. */
export function buildMergeSplitWitness(params: MergeSplitWitnessParams): ShieldCircuitWitness {
  if (params.outputs.length === 0) {
    throw invalidGroth16('at least one output note is required');
  }
  const ins = encodeInputNotes(params.inputs);
  const output_commitments = params.outputs.map((o, j) => frBytesToDecimal(`output[${j}].commitment`, o.commitment));
  const out_amount = params.outputs.map((o, j) => u64ToDecimal(`output[${j}].amount`, o.amount));
  const out_rho = params.outputs.map((o, j) => frBytesToDecimal(`output[${j}].rho`, o.rho));
  return {
    merkle_root: frBytesToDecimal('merkleRoot', params.merkleRoot),
    nullifiers: ins.nullifiers,
    output_commitments,
    relay_fee: u64ToDecimal('relayFee', params.relayFee),
    binding_hash_fr: frBytesToDecimal('bindingHashFr', params.bindingHashFr),
    sk: nonzeroFrBytesToDecimal('sk', params.sk),
    deposit_addr: addressToDecimal(params.depositAddress),
    in_amount: ins.in_amount,
    in_rho: ins.in_rho,
    in_salt: ins.in_salt,
    in_leaf_index: ins.in_leaf_index,
    in_path_elements: ins.in_path_elements,
    out_amount,
    out_rho,
  };
}

export interface WithdrawWitnessParams {
  readonly sk: Uint8Array;
  readonly depositAddress: string | Uint8Array;
  readonly merkleRoot: Uint8Array;
  readonly inputs: readonly ShieldWitnessInputNote[];
  readonly withdrawAmount: bigint | string;
  readonly relayFee: bigint | string;
  readonly changeAmount: bigint | string;
  readonly changeRho: Uint8Array;
  readonly changeCommitment: Uint8Array;
  readonly bindingHashFr: Uint8Array;
}

/** Builds the Circom witness input object for V1 `WithdrawShield`. */
export function buildWithdrawWitness(params: WithdrawWitnessParams): ShieldCircuitWitness {
  const ins = encodeInputNotes(params.inputs);
  const addrDec = addressToDecimal(params.depositAddress);
  return {
    merkle_root: frBytesToDecimal('merkleRoot', params.merkleRoot),
    nullifiers: ins.nullifiers,
    recipient_addr_fr: addrDec,
    withdraw_amount: u64ToDecimal('withdrawAmount', params.withdrawAmount),
    relay_fee: u64ToDecimal('relayFee', params.relayFee),
    change_commitment: frBytesToDecimal('changeCommitment', params.changeCommitment),
    binding_hash_fr: frBytesToDecimal('bindingHashFr', params.bindingHashFr),
    sk: nonzeroFrBytesToDecimal('sk', params.sk),
    deposit_addr: addrDec,
    in_amount: ins.in_amount,
    in_rho: ins.in_rho,
    in_salt: ins.in_salt,
    in_leaf_index: ins.in_leaf_index,
    in_path_elements: ins.in_path_elements,
    change_amount: u64ToDecimal('changeAmount', params.changeAmount),
    change_rho: frBytesToDecimal('changeRho', params.changeRho),
  };
}

// ---------------------------------------------------------------------------
// Phase 2 Universal ShieldJoinSplitV2(32, 2, 2) Witness Builders
// ---------------------------------------------------------------------------

export interface SynthesizeDummyInputOptions {
  /** Optional explicit 32-byte canonical Fr randomness for deterministic tests; defaults to CSPRNG. */
  readonly dummyRho?: Uint8Array;
  /** Optional dummy leaf index in [0, 2^32); defaults to 0n. */
  readonly dummyLeafIndex?: bigint | number | string;
  /** Optional slot-0 nullifier to guarantee pairwise distinctness against. */
  readonly avoidNullifier?: Uint8Array;
}

/**
 * Synthesizes a zero-amount slot-1 dummy input note witness `(amount = 0n, rho, salt = 0n, leafIndex)`
 * with a valid derived unique nullifier `Poseidon4(4, nk, rho, leafIndex)` for `ShieldJoinSplitV2`.
 */
export function synthesizeDummyInputNote(
  sk: Uint8Array,
  options?: SynthesizeDummyInputOptions,
): ShieldWitnessInputNote {
  const keys = deriveShieldKeys(sk);
  const leafIndex = BigInt(leafIndexToDecimal('dummyLeafIndex', options?.dummyLeafIndex ?? 0n));
  if (options?.dummyRho !== undefined) {
    validateCanonicalFrBytes(options.dummyRho);
    const nf = deriveNullifier(keys.nk, options.dummyRho, leafIndex);
    if (options.avoidNullifier !== undefined && bytesEqual(nf, options.avoidNullifier)) {
      throw invalidGroth16('explicit dummyRho produced a nullifier colliding with slot 0');
    }
    return {
      amount: 0n,
      rho: new Uint8Array(options.dummyRho),
      salt: ZERO32,
      leafIndex,
      pathElements: ZERO_PATH_32,
      nullifier: nf,
    };
  }
  for (;;) {
    const rho = generateNoteRandomness();
    const nf = deriveNullifier(keys.nk, rho, leafIndex);
    if (options?.avoidNullifier === undefined || !bytesEqual(nf, options.avoidNullifier)) {
      return {
        amount: 0n,
        rho,
        salt: ZERO32,
        leafIndex,
        pathElements: ZERO_PATH_32,
        nullifier: nf,
      };
    }
  }
}

/**
 * Extracts the canonical 32-byte big-endian nullifiers (`[nullifiers[0], nullifiers[1]]`) from a
 * built witness object (including any automatically synthesized slot-1 dummy nullifier).
 */
export function witnessNullifiersBytes(witness: ShieldCircuitWitness): Uint8Array[] {
  const raw = witness.nullifiers;
  if (!Array.isArray(raw) || raw.length === 0 || typeof raw[0] !== 'string') {
    throw invalidGroth16('witness does not contain a string[] nullifiers field');
  }
  return (raw as string[]).map((dec, i) => {
    if (!DECIMAL.test(dec)) throw invalidGroth16(`witness.nullifiers[${i}] is not canonical decimal`);
    const v = BigInt(dec);
    if (v >= BN254_FR_MODULUS) throw invalidGroth16(`witness.nullifiers[${i}] exceeds BN254 Fr modulus`);
    return frToBytes32(v);
  });
}

function resolveV2Inputs(
  sk: Uint8Array,
  inputs: readonly ShieldWitnessInputNote[],
  dummyOptions?: SynthesizeDummyInputOptions,
): readonly [ShieldWitnessInputNote, ShieldWitnessInputNote] {
  if (inputs.length < 1 || inputs.length > SHIELD_V2_INPUT_COUNT) {
    throw invalidGroth16(`ShieldJoinSplitV2 requires 1 or 2 input notes, got ${inputs.length}`);
  }
  const slot0 = inputs[0]!;
  const slot0Amt = BigInt(u64ToDecimal('input[0].amount', slot0.amount));
  if (slot0Amt === 0n) {
    throw invalidGroth16('input[0].amount must be positive (ALLOW_DUMMY = 0 on slot 0)');
  }
  const slot1 =
    inputs.length === 2
      ? inputs[1]!
      : synthesizeDummyInputNote(sk, {
          ...dummyOptions,
          avoidNullifier: slot0.nullifier,
        });
  validateCanonicalFrBytes(slot0.nullifier);
  validateCanonicalFrBytes(slot1.nullifier);
  if (bytesEqual(slot0.nullifier, slot1.nullifier)) {
    throw invalidGroth16('ShieldJoinSplitV2 input nullifiers must be pairwise distinct');
  }
  return [slot0, slot1];
}

function resolveV2Outputs(
  outputs: readonly ShieldWitnessOutputNote[],
): readonly [ShieldWitnessOutputNote, ShieldWitnessOutputNote] {
  if (outputs.length < 1 || outputs.length > SHIELD_V2_OUTPUT_COUNT) {
    throw invalidGroth16(`ShieldJoinSplitV2 requires 1 or 2 output notes, got ${outputs.length}`);
  }
  const out0 = outputs[0]!;
  const out1 =
    outputs.length === 2
      ? outputs[1]!
      : {
          amount: 0n,
          rho: ZERO32,
          commitment: ZERO32,
        };
  return [out0, out1];
}

export interface UniversalJoinSplitWitnessParams extends SynthesizeDummyInputOptions {
  readonly sk: Uint8Array;
  readonly depositAddress: string | Uint8Array;
  readonly merkleRoot: Uint8Array;
  /** 1 or 2 input notes. When 1 note is supplied, a unique dummy slot-1 witness is auto-synthesized. */
  readonly inputs: readonly ShieldWitnessInputNote[];
  /** 1 or 2 output notes. When 1 note is supplied, slot 1 is padded with zero output `(amount=0, commitment=0)`. */
  readonly outputs: readonly ShieldWitnessOutputNote[];
  readonly publicOutflow: bigint | string;
  readonly relayFee: bigint | string;
  /** 32-byte canonical Fr bytes (`refundOwnerBinding`, `addressToFrBytes(recipient)`, or `ZERO32`). */
  readonly extLockFr: Uint8Array;
  /** `1 = CREATE_SESSION`, `2 = DEPOSIT_SESSION`, `3 = MERGE_SPLIT`, `4 = WITHDRAW`. */
  readonly actionKind: ShieldV2ActionKind;
  readonly bindingHashFr: Uint8Array;
  /** Required for `actionKind in {1, 2}`; defaults to `ZERO32` for `actionKind in {3, 4}`. */
  readonly refundRho?: Uint8Array;
}

/**
 * Builds the Circom witness input object for `ShieldJoinSplitV2(32, 2, 2)` (`circuit_version = 5`),
 * enforcing all public input order and action lock invariants locally prior to witness generation.
 */
export function buildUniversalJoinSplitWitness(params: UniversalJoinSplitWitnessParams): ShieldCircuitWitness {
  const skDec = nonzeroFrBytesToDecimal('sk', params.sk);
  const depositAddrDec = addressToDecimal(params.depositAddress);

  if (
    params.actionKind !== SHIELD_V2_ACTION_KIND.CREATE_SESSION &&
    params.actionKind !== SHIELD_V2_ACTION_KIND.DEPOSIT_SESSION &&
    params.actionKind !== SHIELD_V2_ACTION_KIND.MERGE_SPLIT &&
    params.actionKind !== SHIELD_V2_ACTION_KIND.WITHDRAW
  ) {
    throw invalidGroth16(`actionKind must be 1, 2, 3, or 4, got ${String(params.actionKind)}`);
  }

  const twoInputs = resolveV2Inputs(params.sk, params.inputs, {
    ...(params.dummyRho !== undefined ? { dummyRho: params.dummyRho } : {}),
    ...(params.dummyLeafIndex !== undefined ? { dummyLeafIndex: params.dummyLeafIndex } : {}),
  });
  const twoOutputs = resolveV2Outputs(params.outputs);

  const ins = encodeInputNotes(twoInputs);
  const out_commitments = twoOutputs.map((o, j) => frBytesToDecimal(`output[${j}].commitment`, o.commitment));
  const out_amount = twoOutputs.map((o, j) => u64ToDecimal(`output[${j}].amount`, o.amount));
  const out_rho = twoOutputs.map((o, j) => frBytesToDecimal(`output[${j}].rho`, o.rho));

  for (let j = 0; j < SHIELD_V2_OUTPUT_COUNT; j++) {
    const amt = BigInt(out_amount[j]!);
    const cmZero = isZero32(twoOutputs[j]!.commitment);
    if ((amt === 0n) !== cmZero) {
      throw invalidGroth16(`output[${j}] zero-output mismatch: amount=${amt.toString(10)} vs zeroCommitment=${String(cmZero)}`);
    }
  }

  const outflowDec = u64ToDecimal('publicOutflow', params.publicOutflow);
  const feeDec = u64ToDecimal('relayFee', params.relayFee);
  const extLockDec = frBytesToDecimal('extLockFr', params.extLockFr);

  if (params.actionKind === SHIELD_V2_ACTION_KIND.MERGE_SPLIT) {
    if (BigInt(outflowDec) !== 0n) {
      throw invalidGroth16('MERGE_SPLIT requires publicOutflow == 0');
    }
    if (BigInt(extLockDec) !== 0n) {
      throw invalidGroth16('MERGE_SPLIT requires extLockFr == 0');
    }
  } else {
    if (!isZero32(twoOutputs[1]!.commitment) || BigInt(out_amount[1]!) !== 0n) {
      throw invalidGroth16(`actionKind=${params.actionKind} requires out_commitments[1] == 0 and out_amount[1] == 0`);
    }
    if (params.actionKind === SHIELD_V2_ACTION_KIND.WITHDRAW && extLockDec !== depositAddrDec) {
      throw invalidGroth16('WITHDRAW requires extLockFr == deposit_addr (anti-transfer lock)');
    }
  }

  if (
    (params.actionKind === SHIELD_V2_ACTION_KIND.CREATE_SESSION ||
      params.actionKind === SHIELD_V2_ACTION_KIND.DEPOSIT_SESSION) &&
    params.refundRho === undefined
  ) {
    throw invalidGroth16(`actionKind=${params.actionKind} requires refundRho`);
  }
  const refundRhoDec = frBytesToDecimal('refundRho', params.refundRho ?? ZERO32);

  const sumIn = BigInt(ins.in_amount[0]!) + BigInt(ins.in_amount[1]!);
  const sumOut = BigInt(out_amount[0]!) + BigInt(out_amount[1]!) + BigInt(outflowDec) + BigInt(feeDec);
  if (sumIn !== sumOut) {
    throw invalidGroth16(
      `value conservation violated: in_amount sum (${sumIn.toString(10)}) != out_amount + public_outflow + relay_fee (${sumOut.toString(10)})`,
    );
  }

  return {
    merkle_root: frBytesToDecimal('merkleRoot', params.merkleRoot),
    nullifiers: ins.nullifiers,
    out_commitments,
    public_outflow: outflowDec,
    relay_fee: feeDec,
    ext_lock_fr: extLockDec,
    action_kind: String(params.actionKind),
    binding_hash_fr: frBytesToDecimal('bindingHashFr', params.bindingHashFr),
    sk: skDec,
    deposit_addr: depositAddrDec,
    in_amount: ins.in_amount,
    in_rho: ins.in_rho,
    in_salt: ins.in_salt,
    in_leaf_index: ins.in_leaf_index,
    in_path_elements: ins.in_path_elements,
    out_amount,
    out_rho,
    refund_rho: refundRhoDec,
  };
}

export interface CreateSessionV2WitnessParams extends SynthesizeDummyInputOptions {
  readonly sk: Uint8Array;
  readonly depositAddress: string | Uint8Array;
  readonly merkleRoot: Uint8Array;
  /** 1 or 2 input notes (solves single-note denomination deadlock when spending 2 notes!). */
  readonly inputs: readonly ShieldWitnessInputNote[];
  readonly initialDeposit: bigint | string;
  readonly adminReserve: bigint | string;
  readonly relayFee: bigint | string;
  readonly changeAmount: bigint | string;
  readonly changeRho?: Uint8Array;
  readonly changeCommitment: Uint8Array;
  readonly refundRho: Uint8Array;
  readonly refundOwnerBinding: Uint8Array;
  readonly bindingHashFr: Uint8Array;
}

/** Ergonomic `CREATE_SESSION` (`action_kind = 1`) witness builder for `ShieldJoinSplitV2`. */
export function buildCreateSessionV2Witness(params: CreateSessionV2WitnessParams): ShieldCircuitWitness {
  const initDep = BigInt(u64ToDecimal('initialDeposit', params.initialDeposit));
  const reserve = BigInt(u64ToDecimal('adminReserve', params.adminReserve));
  const publicOutflow = initDep + reserve;
  if (publicOutflow > U64_MAX) {
    throw invalidGroth16('initialDeposit + adminReserve overflows uint64');
  }
  return buildUniversalJoinSplitWitness({
    sk: params.sk,
    depositAddress: params.depositAddress,
    merkleRoot: params.merkleRoot,
    inputs: params.inputs,
    outputs: [
      {
        amount: params.changeAmount,
        rho: params.changeRho ?? ZERO32,
        commitment: params.changeCommitment,
      },
    ],
    publicOutflow,
    relayFee: params.relayFee,
    extLockFr: params.refundOwnerBinding,
    actionKind: SHIELD_V2_ACTION_KIND.CREATE_SESSION,
    bindingHashFr: params.bindingHashFr,
    refundRho: params.refundRho,
    ...(params.dummyRho !== undefined ? { dummyRho: params.dummyRho } : {}),
    ...(params.dummyLeafIndex !== undefined ? { dummyLeafIndex: params.dummyLeafIndex } : {}),
  });
}

export interface DepositSessionV2WitnessParams extends SynthesizeDummyInputOptions {
  readonly sk: Uint8Array;
  readonly depositAddress: string | Uint8Array;
  readonly merkleRoot: Uint8Array;
  /** 1 or 2 input notes (e.g. combining a change note + a refund note into a session top-up!). */
  readonly inputs: readonly ShieldWitnessInputNote[];
  readonly depositAmount: bigint | string;
  readonly relayFee: bigint | string;
  readonly changeAmount: bigint | string;
  readonly changeRho?: Uint8Array;
  readonly changeCommitment: Uint8Array;
  readonly refundRho: Uint8Array;
  readonly refundOwnerBinding: Uint8Array;
  readonly bindingHashFr: Uint8Array;
}

/** Ergonomic `DEPOSIT_SESSION` (`action_kind = 2`) witness builder for `ShieldJoinSplitV2`. */
export function buildDepositSessionV2Witness(params: DepositSessionV2WitnessParams): ShieldCircuitWitness {
  return buildUniversalJoinSplitWitness({
    sk: params.sk,
    depositAddress: params.depositAddress,
    merkleRoot: params.merkleRoot,
    inputs: params.inputs,
    outputs: [
      {
        amount: params.changeAmount,
        rho: params.changeRho ?? ZERO32,
        commitment: params.changeCommitment,
      },
    ],
    publicOutflow: params.depositAmount,
    relayFee: params.relayFee,
    extLockFr: params.refundOwnerBinding,
    actionKind: SHIELD_V2_ACTION_KIND.DEPOSIT_SESSION,
    bindingHashFr: params.bindingHashFr,
    refundRho: params.refundRho,
    ...(params.dummyRho !== undefined ? { dummyRho: params.dummyRho } : {}),
    ...(params.dummyLeafIndex !== undefined ? { dummyLeafIndex: params.dummyLeafIndex } : {}),
  });
}

export interface MergeSplitV2WitnessParams extends SynthesizeDummyInputOptions {
  readonly sk: Uint8Array;
  readonly depositAddress: string | Uint8Array;
  readonly merkleRoot: Uint8Array;
  /** 1 or 2 input notes (1-in-2-out split auto-synthesizes dummy slot 1; 2-in-2-out spends 2 real notes). */
  readonly inputs: readonly ShieldWitnessInputNote[];
  /** 1 or 2 output notes. */
  readonly outputs: readonly ShieldWitnessOutputNote[];
  readonly relayFee: bigint | string;
  readonly bindingHashFr: Uint8Array;
}

/** Ergonomic `MERGE_SPLIT` (`action_kind = 3`) witness builder for `ShieldJoinSplitV2`. */
export function buildMergeSplitV2Witness(params: MergeSplitV2WitnessParams): ShieldCircuitWitness {
  return buildUniversalJoinSplitWitness({
    sk: params.sk,
    depositAddress: params.depositAddress,
    merkleRoot: params.merkleRoot,
    inputs: params.inputs,
    outputs: params.outputs,
    publicOutflow: 0n,
    relayFee: params.relayFee,
    extLockFr: ZERO32,
    actionKind: SHIELD_V2_ACTION_KIND.MERGE_SPLIT,
    bindingHashFr: params.bindingHashFr,
    ...(params.dummyRho !== undefined ? { dummyRho: params.dummyRho } : {}),
    ...(params.dummyLeafIndex !== undefined ? { dummyLeafIndex: params.dummyLeafIndex } : {}),
  });
}

export const SHIELD_LINKABLE_DUST_SWEEP_FORBIDDEN = 'SHIELD_LINKABLE_DUST_SWEEP_FORBIDDEN' as const;
export const SHIELD_WITHDRAW_DENOMINATION_INVALID = 'SHIELD_WITHDRAW_DENOMINATION_INVALID' as const;
export const SHIELD_RELAY_FEE_UNQUANTIZED = 'SHIELD_RELAY_FEE_UNQUANTIZED' as const;
export const DEFAULT_SHIELD_DENOMINATIONS = [
  100_000n,
  500_000n,
  1_000_000n,
  5_000_000n,
  10_000_000n,
  50_000_000n,
  100_000_000n,
] as const;
export const DEFAULT_SHIELD_RELAY_FEE_STEP = 500n;
export const DEFAULT_SHIELD_DENOMINATION_QUANTUM = 100_000n;
export const DEFAULT_SHIELD_RELAY_FEE_QUANTUM = 10_000n;

/**
 * Normalizes and validates an allowed shield denomination set (positive uint64 atomic units,
 * deduplicated and sorted ascending; defaults to the canonical 7-tier `DEFAULT_SHIELD_DENOMINATIONS`).
 */
export function normalizeShieldDenominations(
  denominations?: readonly (bigint | string)[],
): readonly bigint[] {
  if (denominations === undefined) {
    return DEFAULT_SHIELD_DENOMINATIONS;
  }
  if (denominations.length === 0) {
    throw invalidGroth16('shieldDenominations must be non-empty');
  }
  const uniq = new Set<bigint>();
  for (let i = 0; i < denominations.length; i++) {
    const val = BigInt(u64ToDecimal(`shieldDenominations[${i}]`, denominations[i]!));
    if (val <= 0n) {
      throw invalidGroth16(`shieldDenominations[${i}] must be positive`);
    }
    uniq.add(val);
  }
  return [...uniq].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

/**
 * Derives the active chain relay-fee quantization step (`min(denominations) / 200` when divisible
 * by `200`, else `1n` — `500n` under `DEFAULT_SHIELD_DENOMINATIONS`), matching `node`
 * `x/shield/types/params.go:RelayFeeQuantizationStep()` 1-to-1.
 */
export function deriveRelayFeeQuantizationStep(
  denominations?: readonly (bigint | string)[],
): bigint {
  const norm = normalizeShieldDenominations(denominations);
  const minDenom = norm[0]!;
  return minDenom >= 200n && minDenom % 200n === 0n ? minDenom / 200n : 1n;
}

/**
 * Validates that `withdrawAmount` is an exact member of the active `shieldDenominations` set
 * before spending CPU on Groth16 proving or exposing nullifiers to a relayer (`R2-SDK-04`).
 */
export function assertValidShieldDenomination(
  withdrawAmount: bigint | string,
  denominations?: readonly (bigint | string)[],
): bigint {
  const withdrawAmt = BigInt(u64ToDecimal('withdrawAmount', withdrawAmount));
  const norm = normalizeShieldDenominations(denominations);
  if (!norm.includes(withdrawAmt)) {
    const allowedText = norm.map((d) => d.toString(10)).join(', ');
    throw new TrueOpenError(
      'SDK_LOCAL',
      SHIELD_WITHDRAW_DENOMINATION_INVALID,
      `shield withdrawal: withdrawAmount (${withdrawAmt.toString(10)}) is not in allowed shieldDenominations ([${allowedText}]); choose an exact allowed denomination and keep any remainder in a non-zero change note`,
      {
        category: 'invalid',
        details: {
          withdrawAmount: withdrawAmt.toString(10),
          allowedDenominations: norm.map((d) => d.toString(10)),
        },
      },
    );
  }
  return withdrawAmt;
}

/**
 * Validates that `relayFee` is quantized to the chain's active `relayFeeQuantizationStep`
 * (`minDenom / 200` = `500n` by default) on every `ACTIVE` spend (`R2-SDK-04`).
 */
export function assertValidShieldRelayFee(
  relayFee: bigint | string,
  quantizationStep?: bigint,
  denominations?: readonly (bigint | string)[],
): bigint {
  const feeAmt = BigInt(u64ToDecimal('relayFee', relayFee));
  const step = quantizationStep ?? deriveRelayFeeQuantizationStep(denominations);
  if (step <= 0n) {
    throw invalidGroth16('relayFeeQuantizationStep must be positive');
  }
  if (feeAmt > 0n && feeAmt % step !== 0n) {
    throw new TrueOpenError(
      'SDK_LOCAL',
      SHIELD_RELAY_FEE_UNQUANTIZED,
      `shield spend: relayFee (${feeAmt.toString(10)}) is not a multiple of active relayFeeQuantizationStep (${step.toString(10)}); quantize relayFee to ${step.toString(10)} and retain any sub-step remainder in a change note`,
      {
        category: 'invalid',
        details: {
          relayFee: feeAmt.toString(10),
          relayFeeQuantizationStep: step.toString(10),
        },
      },
    );
  }
  return feeAmt;
}

export interface DustSweepPrivacyCheckInput {
  readonly withdrawAmount: bigint | string;
  readonly relayFee: bigint | string;
  readonly changeAmount: bigint | string;
  /** `true` when any spent input note carries a non-zero session refund salt / provenance. */
  readonly hasRefundInput?: boolean;
  /** Allowed on-chain shield denominations (defaults to canonical 7-tier `DEFAULT_SHIELD_DENOMINATIONS`). */
  readonly shieldDenominations?: readonly (bigint | string)[];
  /** On-chain active relay-fee quantization step (defaults to `min(shieldDenominations) / 200` = `500n`). */
  readonly relayFeeQuantizationStep?: bigint;
  /** Denomination bucket quantum required for unlinkable zero-change withdrawals (default `100_000n`). */
  readonly denominationQuantum?: bigint;
  /** Relay fee bucket quantum required for unlinkable zero-change withdrawals (default `10_000n`). */
  readonly relayFeeQuantum?: bigint;
  /**
   * Explicit caller opt-in acknowledging that a unique-amount or refund-note zero-change dust-sweep
   * publicly links `recipientAddress` (`== depositAddress`) to the source session refund fingerprint.
   * Note: on-chain denomination membership and `relayFeeQuantizationStep` (`500n`) rules still apply!
   */
  readonly allowLinkableDustSweep?: boolean;
}

export interface DustSweepPrivacyCheckResult {
  readonly linkable: boolean;
  readonly warning?: string;
}

/**
 * Enforces on-chain denomination / zero-change relay-fee quantization pre-checks (`R2-SDK-04`)
 * and the stricter zero-change (`changeAmount == 0`) `S-4` amount-fingerprint privacy guard:
 * 1. `withdrawAmount` MUST be an exact member of `shieldDenominations` on all withdrawals
 *    (regardless of `changeAmount` or `allowLinkableDustSweep`).
 * 2. Normal change-bearing withdrawals (`changeAmount > 0`) allow any valid non-negative `relayFee`
 *    accepted by the relayer (`<= ShieldRelayFeeMax`).
 * 3. Zero-change withdrawals (`changeAmount == 0`) MUST satisfy `relayFee % relayFeeQuantizationStep === 0n`
 *    (`500n` by default, even when `allowLinkableDustSweep: true`), AND also enforce the `S-4`
 *    privacy guard (`relayFee % relayFeeQuantum === 0n` and `!hasRefundInput` unless
 *    `allowLinkableDustSweep: true` is passed).
 */
export function assertUnlinkableWithdrawAmounts(input: DustSweepPrivacyCheckInput): DustSweepPrivacyCheckResult {
  const withdrawAmt = assertValidShieldDenomination(input.withdrawAmount, input.shieldDenominations);
  const feeAmt = BigInt(u64ToDecimal('relayFee', input.relayFee));
  const changeAmt = BigInt(u64ToDecimal('changeAmount', input.changeAmount));
  if (changeAmt > 0n) {
    return { linkable: false };
  }

  // Zero-change withdrawal: node strictly enforces relay_fee % relayFeeQuantizationStep == 0 (500n).
  assertValidShieldRelayFee(
    feeAmt,
    input.relayFeeQuantizationStep,
    input.shieldDenominations,
  );

  const denomQuantum = input.denominationQuantum ?? DEFAULT_SHIELD_DENOMINATION_QUANTUM;
  const feeQuantum = input.relayFeeQuantum ?? DEFAULT_SHIELD_RELAY_FEE_QUANTUM;
  if (denomQuantum <= 0n || feeQuantum <= 0n) {
    throw invalidGroth16('denominationQuantum and relayFeeQuantum must be positive');
  }

  const unquantizedWithdraw = withdrawAmt % denomQuantum !== 0n;
  const unquantizedFee = feeAmt % feeQuantum !== 0n;
  const refundZeroChange = input.hasRefundInput === true;

  if (!unquantizedWithdraw && !unquantizedFee && !refundZeroChange) {
    return { linkable: false };
  }

  const reasons: string[] = [];
  if (unquantizedWithdraw) {
    reasons.push(
      `withdrawAmount (${withdrawAmt.toString(10)}) is not a multiple of denominationQuantum (${denomQuantum.toString(10)})`,
    );
  }
  if (unquantizedFee) {
    reasons.push(
      `relayFee (${feeAmt.toString(10)}) is not quantized to relayFeeQuantum (${feeQuantum.toString(10)})`,
    );
  }
  if (refundZeroChange) {
    reasons.push('zero-change sweep directly spends a session refund note whose exact refund amount is public on-chain');
  }

  const warning =
    `Privacy linkability warning (S-4): zero-change dust-sweep reveals public outflow (${withdrawAmt.toString(10)}) + ` +
    `relayFee (${feeAmt.toString(10)}) to depositAddress (${reasons.join('; ')}), which can correlate your deposit ` +
    'address with a closed shielded session.';

  if (input.allowLinkableDustSweep !== true) {
    const activeStep =
      input.relayFeeQuantizationStep ?? deriveRelayFeeQuantizationStep(input.shieldDenominations);
    throw new TrueOpenError(
      'SDK_LOCAL',
      SHIELD_LINKABLE_DUST_SWEEP_FORBIDDEN,
      `${warning} Withdraw an allowed denomination with a quantized relayFee and keep any remainder in a non-zero change note (or pass allowLinkableDustSweep: true when relayFee is already a multiple of ${activeStep.toString(10)}).`,
      {
        category: 'invalid',
        details: {
          withdrawAmount: withdrawAmt.toString(10),
          relayFee: feeAmt.toString(10),
          denominationQuantum: denomQuantum.toString(10),
          relayFeeQuantum: feeQuantum.toString(10),
          relayFeeQuantizationStep: activeStep.toString(10),
          hasRefundInput: refundZeroChange,
        },
      },
    );
  }

  return { linkable: true, warning };
}

export interface WithdrawV2WitnessParams extends SynthesizeDummyInputOptions {
  readonly sk: Uint8Array;
  readonly depositAddress: string | Uint8Array;
  /** Optional explicit recipient address (must equal `depositAddress` per anti-transfer invariant). */
  readonly recipientAddress?: string | Uint8Array;
  readonly merkleRoot: Uint8Array;
  /** 1 or 2 input notes. */
  readonly inputs: readonly ShieldWitnessInputNote[];
  readonly withdrawAmount: bigint | string;
  /** Standard relay fee or dust-sweep relay fee when `changeAmount == 0` (`changeCommitment == ZERO32`). */
  readonly relayFee: bigint | string;
  readonly changeAmount: bigint | string;
  readonly changeRho?: Uint8Array;
  readonly changeCommitment: Uint8Array;
  readonly bindingHashFr: Uint8Array;
  /** Explicit opt-in required to allow unquantized or refund-note zero-change dust-sweeps (`S-4`). */
  readonly allowLinkableDustSweep?: boolean;
  readonly shieldDenominations?: readonly (bigint | string)[];
  readonly relayFeeQuantizationStep?: bigint;
  readonly denominationQuantum?: bigint;
  readonly relayFeeQuantum?: bigint;
  /** Optional callback invoked with a privacy warning when `allowLinkableDustSweep: true` permits a linkable dust-sweep. */
  readonly onPrivacyWarning?: (warning: string) => void;
}

/** Ergonomic `WITHDRAW` (`action_kind = 4`) witness builder for `ShieldJoinSplitV2` (enforces `R2-SDK-04` denomination/step checks and `S-4` Dust-Sweep Fingerprint Guard). */
export function buildWithdrawV2Witness(params: WithdrawV2WitnessParams): ShieldCircuitWitness {
  const recRaw20 =
    params.recipientAddress !== undefined
      ? params.recipientAddress instanceof Uint8Array
        ? params.recipientAddress
        : canonicalAccountAddressBytes('recipient_address', params.recipientAddress)
      : params.depositAddress instanceof Uint8Array
        ? params.depositAddress
        : canonicalAccountAddressBytes('deposit_address', params.depositAddress);
  const witness = buildUniversalJoinSplitWitness({
    sk: params.sk,
    depositAddress: params.depositAddress,
    merkleRoot: params.merkleRoot,
    inputs: params.inputs,
    outputs: [
      {
        amount: params.changeAmount,
        rho: params.changeRho ?? ZERO32,
        commitment: params.changeCommitment,
      },
    ],
    publicOutflow: params.withdrawAmount,
    relayFee: params.relayFee,
    extLockFr: addressToFrBytes(recRaw20),
    actionKind: SHIELD_V2_ACTION_KIND.WITHDRAW,
    bindingHashFr: params.bindingHashFr,
    ...(params.dummyRho !== undefined ? { dummyRho: params.dummyRho } : {}),
    ...(params.dummyLeafIndex !== undefined ? { dummyLeafIndex: params.dummyLeafIndex } : {}),
  });

  const hasRefundInput = params.inputs.some((n) => n.salt !== undefined && !isZero32(n.salt));
  const check = assertUnlinkableWithdrawAmounts({
    withdrawAmount: params.withdrawAmount,
    relayFee: params.relayFee,
    changeAmount: params.changeAmount,
    hasRefundInput,
    ...(params.shieldDenominations !== undefined ? { shieldDenominations: params.shieldDenominations } : {}),
    ...(params.relayFeeQuantizationStep !== undefined
      ? { relayFeeQuantizationStep: params.relayFeeQuantizationStep }
      : {}),
    ...(params.denominationQuantum !== undefined ? { denominationQuantum: params.denominationQuantum } : {}),
    ...(params.relayFeeQuantum !== undefined ? { relayFeeQuantum: params.relayFeeQuantum } : {}),
    ...(params.allowLinkableDustSweep !== undefined ? { allowLinkableDustSweep: params.allowLinkableDustSweep } : {}),
  });
  if (check.warning !== undefined) {
    params.onPrivacyWarning?.(check.warning);
  }
  return witness;
}

// ---------------------------------------------------------------------------
// Groth16 Provers (`proveShieldWithSnarkjs` & `proveShieldFast`)
// ---------------------------------------------------------------------------

function finalizeProofResult(proof: SnarkjsGroth16Proof, publicSignals: string[]): ShieldProofResult {
  for (let i = 0; i < publicSignals.length; i++) {
    const s = publicSignals[i]!;
    if (!DECIMAL.test(s) || BigInt(s) >= BN254_FR_MODULUS) {
      throw invalidGroth16(`publicSignals[${i}] is not a canonical BN254 Fr scalar`);
    }
  }
  return {
    proof: encodeSnarkjsProofToGnark128(proof),
    publicSignals,
    rawProof: proof,
  };
}

/**
 * Generates a BN254 Groth16 proof via a snarkjs-compatible prover and encodes it
 * into the canonical 128-byte compressed gnark-crypto format.
 */
export async function proveShieldWithSnarkjs(
  prover: SnarkjsGroth16Prover,
  witnessInput: ShieldCircuitWitness,
  wasmFile: string | Uint8Array,
  zkeyFile: string | Uint8Array,
  artifactGuardOpts?: AssertProductionShieldArtifactOptions,
): Promise<ShieldProofResult> {
  if (artifactGuardOpts !== undefined) {
    assertProductionShieldArtifact(zkeyFile, artifactGuardOpts);
  }
  const { proof, publicSignals } = await prover.fullProve(witnessInput, wasmFile, zkeyFile);
  return finalizeProofResult(proof, publicSignals);
}

interface ResolvedSnarkjsModule {
  readonly entryPath?: string;
  readonly groth16: SnarkjsGroth16Prover;
  readonly wtns?: {
    calculate(
      input: ShieldCircuitWitness,
      wasmFile: string | Uint8Array,
      wtnsFileName: string,
    ): Promise<void>;
  };
}

function isNodeRuntime(): boolean {
  return typeof process !== 'undefined' && typeof process.versions?.node === 'string';
}

async function resolveNodeSnarkjsPath(
  wasmFile: string | Uint8Array,
  explicitPath?: string,
): Promise<string | undefined> {
  if (!isNodeRuntime()) return undefined;
  if (explicitPath !== undefined && explicitPath !== '') return explicitPath;
  const { createRequire } = await import('node:module');
  const path = await import('node:path');
  const fs = await import('node:fs');

  const anchors: string[] = [];
  if (typeof wasmFile === 'string' && wasmFile !== '') {
    let dir = path.dirname(path.resolve(wasmFile));
    for (let depth = 0; depth < 8; depth++) {
      const pkg = path.join(dir, 'package.json');
      if (fs.existsSync(pkg)) anchors.push(pkg);
      const parent = path.dirname(dir);
      if (parent === dir) break;
      dir = parent;
    }
  }
  const cwd = process.cwd();
  const circuitsPkg = path.join(cwd, 'circuits', 'shield', 'package.json');
  if (fs.existsSync(circuitsPkg)) anchors.push(circuitsPkg);
  const rootPkg = path.join(cwd, 'package.json');
  if (fs.existsSync(rootPkg)) anchors.push(rootPkg);

  for (const anchor of anchors) {
    try {
      return createRequire(anchor).resolve('snarkjs');
    } catch {
      // Try next anchor.
    }
  }
  return undefined;
}

async function loadSnarkjsModule(
  wasmFile: string | Uint8Array,
  explicitPath?: string,
): Promise<ResolvedSnarkjsModule> {
  const entryPath = await resolveNodeSnarkjsPath(wasmFile, explicitPath);
  if (entryPath !== undefined) {
    const { pathToFileURL } = await import('node:url');
    const mod = (await import(pathToFileURL(entryPath).href)) as {
      groth16?: SnarkjsGroth16Prover;
      wtns?: ResolvedSnarkjsModule['wtns'];
      default?: { groth16?: SnarkjsGroth16Prover; wtns?: ResolvedSnarkjsModule['wtns'] };
    };
    const groth16 = mod.groth16 ?? mod.default?.groth16;
    const wtns = mod.wtns ?? mod.default?.wtns;
    if (groth16) {
      return { entryPath, groth16, ...(wtns !== undefined ? { wtns } : {}) };
    }
  }
  const specifier = 'snarkjs';
  const mod = (await import(specifier)) as {
    groth16?: SnarkjsGroth16Prover;
    wtns?: ResolvedSnarkjsModule['wtns'];
    default?: { groth16?: SnarkjsGroth16Prover; wtns?: ResolvedSnarkjsModule['wtns'] };
  };
  const groth16 = mod.groth16 ?? mod.default?.groth16;
  const wtns = mod.wtns ?? mod.default?.wtns;
  if (!groth16) {
    throw invalidGroth16('unable to load snarkjs.groth16 prover');
  }
  return { groth16, ...(wtns !== undefined ? { wtns } : {}) };
}

const SNARKJS_WORKER_EVAL_SCRIPT = `
const Module = require('node:module');
const wt = require('node:worker_threads');
const { parentPort, workerData } = wt;
const { pathToFileURL } = require('node:url');

// Bypass web-worker/cjs/node.js's isMainThread assumption so ffjavascript can spawn
// multi-core WASM MSM/FFT sub-workers seamlessly from inside a dedicated worker_thread.
const origLoad = Module._load;
Module._load = function patchedLoad(request, parent, isMain) {
  if (request === 'web-worker') {
    return class NodeDataUrlSubWorker {
      constructor(url) {
        const str = String(url);
        const b64Idx = str.indexOf('base64,');
        const code = b64Idx >= 0 ? Buffer.from(str.slice(b64Idx + 7), 'base64').toString('utf8') : str;
        const boot = [
          "const { parentPort } = require('node:worker_threads');",
          "const self = globalThis;",
          "globalThis.self = self;",
          "self.postMessage = (d, t) => parentPort.postMessage(d, t);",
          "self.close = () => process.exit(0);",
          "parentPort.on('message', (data) => { if (typeof self.onmessage === 'function') self.onmessage({ data }); });",
          code,
        ].join('\\n');
        this._w = new wt.Worker(boot, { eval: true });
      }
      addEventListener(type, listener) {
        if (type === 'message') this._w.on('message', (data) => listener({ data }));
        else if (type === 'error') this._w.on('error', listener);
      }
      removeEventListener() {}
      postMessage(data, transferList) {
        this._w.postMessage(data, transferList);
      }
      terminate() {
        return this._w.terminate();
      }
    };
  }
  return origLoad.call(this, request, parent, isMain);
};

(async () => {
  let groth16;
  try {
    const mod = await import(pathToFileURL(workerData.snarkjsPath).href);
    groth16 = mod.groth16 || (mod.default && mod.default.groth16);
    if (!groth16 || typeof groth16.fullProve !== 'function') {
      throw new Error('snarkjs.groth16.fullProve not found in worker');
    }
  } catch (err) {
    parentPort.postMessage({
      ok: false,
      stage: 'load',
      message: err && err.message ? String(err.message) : String(err),
    });
    return;
  }
  try {
    const res = await groth16.fullProve(
      workerData.witnessInput,
      workerData.wasmFile,
      workerData.zkeyFile
    );
    if (globalThis.curve_bn128 && typeof globalThis.curve_bn128.terminate === 'function') {
      await globalThis.curve_bn128.terminate();
    }
    parentPort.postMessage({ ok: true, proof: res.proof, publicSignals: res.publicSignals });
  } catch (err) {
    if (globalThis.curve_bn128 && typeof globalThis.curve_bn128.terminate === 'function') {
      await globalThis.curve_bn128.terminate().catch(() => {});
    }
    parentPort.postMessage({
      ok: false,
      stage: 'prove',
      message: err && err.message ? String(err.message) : String(err),
    });
  }
})();
`;

class WorkerProveFailureError extends Error {
  readonly causeError: TrueOpenError;
  constructor(message: string) {
    super(message);
    this.causeError = invalidGroth16(message);
  }
}

async function proveWithNodeWorkerThread(
  snarkjsPath: string,
  witnessInput: ShieldCircuitWitness,
  wasmFile: string | Uint8Array,
  zkeyFile: string | Uint8Array,
): Promise<ShieldProofResult> {
  const { Worker } = await import('node:worker_threads');
  return new Promise<ShieldProofResult>((resolve, reject) => {
    let settled = false;
    const worker = new Worker(SNARKJS_WORKER_EVAL_SCRIPT, {
      eval: true,
      workerData: {
        snarkjsPath,
        witnessInput,
        wasmFile,
        zkeyFile,
      },
    });
    const finish = (fn: () => void) => {
      if (settled) return;
      settled = true;
      void worker.terminate().finally(fn);
    };
    worker.on(
      'message',
      (msg: {
        ok: boolean;
        stage?: 'load' | 'prove';
        proof?: SnarkjsGroth16Proof;
        publicSignals?: string[];
        message?: string;
      }) => {
        if (msg.ok && msg.proof && Array.isArray(msg.publicSignals)) {
          finish(() => {
            try {
              resolve(finalizeProofResult(msg.proof!, msg.publicSignals!));
            } catch (err) {
              reject(err);
            }
          });
        } else if (msg.stage === 'prove') {
          finish(() => reject(new WorkerProveFailureError(msg.message ?? 'worker circuit proving failed')));
        } else {
          finish(() => reject(invalidGroth16(msg.message ?? 'worker module load failed')));
        }
      },
    );
    worker.on('error', (err) => {
      finish(() => reject(err));
    });
    worker.on('exit', (code) => {
      if (!settled) {
        settled = true;
        reject(invalidGroth16(`prover worker exited unexpectedly with code ${code}`));
      }
    });
  });
}

async function proveWithRapidsnark(
  rapidsnarkBin: string,
  witnessInput: ShieldCircuitWitness,
  wasmFile: string | Uint8Array,
  zkeyFile: string | Uint8Array,
  options?: ProveShieldFastOptions,
): Promise<ShieldProofResult> {
  const fs = await import('node:fs/promises');
  const os = await import('node:os');
  const path = await import('node:path');
  const { execFile } = await import('node:child_process');
  const { promisify } = await import('node:util');
  const execFileAsync = promisify(execFile);

  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'trueopen-shield-prove-'));
  try {
    const wtnsPath = path.join(tmpDir, 'witness.wtns');
    const proofPath = path.join(tmpDir, 'proof.json');
    const publicPath = path.join(tmpDir, 'public.json');
    let zkeyPath: string;
    if (typeof zkeyFile === 'string') {
      zkeyPath = zkeyFile;
    } else {
      zkeyPath = path.join(tmpDir, 'circuit.zkey');
      await fs.writeFile(zkeyPath, zkeyFile);
    }

    if (options?.wtnsCalculate !== undefined) {
      await options.wtnsCalculate(witnessInput, wasmFile, wtnsPath);
    } else {
      const snark = await loadSnarkjsModule(wasmFile, options?.snarkjsPath);
      if (!snark.wtns) {
        throw invalidGroth16('snarkjs.wtns.calculate is required to generate .wtns for rapidsnark');
      }
      await snark.wtns.calculate(witnessInput, wasmFile, wtnsPath);
    }

    await execFileAsync(rapidsnarkBin, [zkeyPath, wtnsPath, proofPath, publicPath], {
      timeout: options?.timeoutMs ?? 60_000,
    });

    const rawProof = JSON.parse(await fs.readFile(proofPath, 'utf8')) as SnarkjsGroth16Proof;
    const publicSignals = JSON.parse(await fs.readFile(publicPath, 'utf8')) as string[];
    if (!Array.isArray(publicSignals)) {
      throw invalidGroth16('rapidsnark public.json did not contain a JSON array');
    }
    return finalizeProofResult(rawProof, publicSignals);
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true }).catch(() => undefined);
  }
}

/**
 * High-throughput non-blocking BN254 Groth16 prover supporting:
 * 1. Optional native `rapidsnark` C++/ASM fast-path (`options.rapidsnarkBin` or `RAPIDSNARK_BIN` env),
 * 2. Non-blocking multi-core Node `worker_threads` parallel proving (`useWorkerThread: true` default on Node),
 * 3. Automatic fallback to in-process `snarkjs.groth16.fullProve`.
 */
export async function proveShieldFast(
  witnessInput: ShieldCircuitWitness,
  wasmFile: string | Uint8Array,
  zkeyFile: string | Uint8Array,
  options?: ProveShieldFastOptions,
): Promise<ShieldFastProofResult> {
  if (options?.chainId !== undefined || options?.allowDevArtifacts !== undefined) {
    assertProductionShieldArtifact(zkeyFile, {
      ...(options.chainId !== undefined ? { chainId: options.chainId } : {}),
      ...(options.allowDevArtifacts !== undefined ? { allowDevArtifacts: options.allowDevArtifacts } : {}),
    });
  }
  const startMs = Date.now();
  const allowFallback = options?.allowFallback ?? true;
  const onNode = isNodeRuntime();
  const rapidsnarkBin =
    options?.rapidsnarkBin ?? (onNode ? process.env.RAPIDSNARK_BIN : undefined);

  // 1. Native rapidsnark binary fast-path when configured.
  if (onNode && rapidsnarkBin !== undefined && rapidsnarkBin !== '') {
    try {
      const res = await proveWithRapidsnark(rapidsnarkBin, witnessInput, wasmFile, zkeyFile, options);
      return {
        ...res,
        backend: 'rapidsnark',
        durationMs: Date.now() - startMs,
      };
    } catch (err) {
      if (!allowFallback) throw err;
    }
  }

  // 2. Non-blocking Node worker_threads parallel proving path.
  const useWorker = options?.useWorkerThread ?? (onNode && options?.prover === undefined);
  if (onNode && useWorker) {
    try {
      const snarkjsPath = await resolveNodeSnarkjsPath(wasmFile, options?.snarkjsPath);
      if (snarkjsPath === undefined) {
        throw invalidGroth16('unable to resolve snarkjs module path for worker_threads');
      }
      const res = await proveWithNodeWorkerThread(snarkjsPath, witnessInput, wasmFile, zkeyFile);
      return {
        ...res,
        backend: 'worker_thread',
        durationMs: Date.now() - startMs,
      };
    } catch (err) {
      if (err instanceof WorkerProveFailureError) throw err.causeError;
      if (!allowFallback) throw err;
    }
  }

  // 3. Fallback to snarkjs.groth16.fullProve (explicit prover or dynamically loaded snarkjs).
  const prover = options?.prover ?? (await loadSnarkjsModule(wasmFile, options?.snarkjsPath)).groth16;
  const res = await proveShieldWithSnarkjs(prover, witnessInput, wasmFile, zkeyFile);
  return {
    ...res,
    backend: 'snarkjs',
    durationMs: Date.now() - startMs,
  };
}
