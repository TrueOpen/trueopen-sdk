import { canonicalAccountAddressBytes } from '../codec/address';
import { sha256 } from '../codec/hash';
import { TrueOpenError } from '../errors/errors';
import {
  BN254_FR_MODULUS,
  SHIELD_FIELD_BYTES,
  addressToFrBytes,
  bytesToCanonicalFr,
  isZero32,
  validateCanonicalFrBytes,
} from './poseidon';
import { SHIELD_MAX_LEAVES, SHIELD_MERKLE_DEPTH, SHIELD_PROOF_BYTES } from './notes';

/** BN254 base field prime p. */
export const BN254_FP_MODULUS =
  21888242871839275222246405745257275088696311157297823662689037894645226208583n;

const BN254_FP_HALF = (BN254_FP_MODULUS - 1n) >> 1n;
const COMPRESSED_SMALLEST = 0x80; // 0b10 << 6
const COMPRESSED_LARGEST = 0xc0; // 0b11 << 6

const U64_MAX = (1n << 64n) - 1n;
const DECIMAL = /^(0|[1-9][0-9]*)$/;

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
    input: Record<string, string | string[] | string[][]>,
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
export function encodeSnarkjsVkToGnarkBytes(vk: SnarkjsVerifyingKey): {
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

  return {
    verifyingKey: out,
    verifyingKeyHash: sha256(out),
    publicInputCount: icBytes.length - 1,
  };
}

function frBytesToDecimal(label: string, b: Uint8Array): string {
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

function addressToDecimal(value: string | Uint8Array): string {
  const raw20 = value instanceof Uint8Array ? value : canonicalAccountAddressBytes('deposit_address', value);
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

/** Builds the Circom witness input object for `CreateShieldedSession`. */
export function buildCreateSessionWitness(
  params: CreateSessionWitnessParams,
): Record<string, string | string[] | string[][]> {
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

/** Builds the Circom witness input object for `DepositShieldedSession`. */
export function buildDepositSessionWitness(
  params: DepositSessionWitnessParams,
): Record<string, string | string[] | string[][]> {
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

/** Builds the Circom witness input object for `MergeSplitShield`. */
export function buildMergeSplitWitness(
  params: MergeSplitWitnessParams,
): Record<string, string | string[] | string[][]> {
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

/** Builds the Circom witness input object for `WithdrawShield`. */
export function buildWithdrawWitness(
  params: WithdrawWitnessParams,
): Record<string, string | string[] | string[][]> {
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

/**
 * Generates a BN254 Groth16 proof via a snarkjs-compatible prover and encodes it
 * into the canonical 128-byte compressed gnark-crypto format.
 */
export async function proveShieldWithSnarkjs(
  prover: SnarkjsGroth16Prover,
  witnessInput: Record<string, string | string[] | string[][]>,
  wasmFile: string | Uint8Array,
  zkeyFile: string | Uint8Array,
): Promise<ShieldProofResult> {
  const { proof, publicSignals } = await prover.fullProve(witnessInput, wasmFile, zkeyFile);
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
