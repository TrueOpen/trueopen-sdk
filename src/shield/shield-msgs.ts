import { canonicalAccountAddressBytes } from '../codec/address';
import { hash32Text } from '../codec/hash32';
import { bytesToBase64 as base64 } from '../codec/wire';
import { ProtoReader, ProtoWriter } from '../codec/protobuf';
import { TrueOpenError } from '../errors/errors';
import type { AminoJsonValue, AminoMsg } from '../transport/amino-json';
import { bytesEqual, toHex } from '../util/bytes';
import { SHIELD_PROOF_BYTES, parseCircuitVersion, parseShieldAmount } from './notes';
import { isZero32, validateCanonicalFrBytes } from './poseidon';

export const SHIELD_TYPE_URL = {
  depositShield: '/shield.v1.MsgDepositShield',
  withdrawShield: '/shield.v1.MsgWithdrawShield',
} as const;

export const SHIELD_AMINO_NAME = {
  depositShield: 'trueopen/x/shield/MsgDepositShield',
  withdrawShield: 'trueopen/x/shield/MsgWithdrawShield',
} as const;

const MUTATION_STATUS_V1 = [
  'MUTATION_STATUS_V1_UNSPECIFIED',
  'MUTATION_STATUS_V1_APPLIED',
  'MUTATION_STATUS_V1_NOOP',
] as const;

function mutationStatus(value: bigint): string {
  return MUTATION_STATUS_V1[Number(value)] ?? `MUTATION_STATUS_V1_UNKNOWN_${value.toString()}`;
}

function encodeAmount(atomicUnits: string): Uint8Array {
  return new ProtoWriter().string(1, atomicUnits).finish();
}

/** shield.v1.MsgDepositShield input. */
export interface MsgDepositShieldInput {
  readonly depositorAddress: string;
  /** Fixed denomination in atomic units matching ShieldParamsV1.shield_denominations (positive, uint64). */
  readonly amount: string;
  /** 32-byte canonical BN254 Fr scalar: Poseidon3(DOMAIN_NOTE_SECRET, pk, rho). */
  readonly noteSecretCommitment: Uint8Array;
  /** Optional bounded encrypted memo bytes. */
  readonly encryptedMemo?: Uint8Array;
}

export interface MsgDepositShieldResult {
  readonly leafIndex: bigint;
  readonly noteCommitment: string;
  readonly newRoot: string;
  readonly status: string;
}

function invalidShieldMsg(why: string): TrueOpenError {
  return new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SHIELD_INVALID', `shielded pool: ${why}`);
}

function validateDepositInput(m: MsgDepositShieldInput): string {
  canonicalAccountAddressBytes('depositor_address', m.depositorAddress);
  validateCanonicalFrBytes(m.noteSecretCommitment);
  return parseShieldAmount('amount', m.amount, true);
}

export function encodeMsgDepositShield(m: MsgDepositShieldInput): Uint8Array {
  const amount = validateDepositInput(m);
  const w = new ProtoWriter()
    .string(1, m.depositorAddress)
    .message(2, encodeAmount(amount))
    .bytes(3, m.noteSecretCommitment);
  if (m.encryptedMemo !== undefined && m.encryptedMemo.length > 0) {
    w.bytes(4, m.encryptedMemo);
  }
  return w.finish();
}

export function decodeMsgDepositShieldResponse(data: Uint8Array): MsgDepositShieldResult {
  const r = new ProtoReader(data);
  let leafIndex = 0n;
  let noteCommitment: Uint8Array | undefined;
  let newRoot: Uint8Array | undefined;
  let status = 'MUTATION_STATUS_V1_UNSPECIFIED';
  while (!r.eof) {
    const tag = r.tag();
    switch (tag.field) {
      case 1:
        leafIndex = r.uint64();
        break;
      case 2:
        noteCommitment = r.bytes();
        break;
      case 3:
        newRoot = r.bytes();
        break;
      case 4:
        status = mutationStatus(r.uint64());
        break;
      default:
        r.skip(tag.wire);
    }
  }
  if (noteCommitment === undefined || noteCommitment.length !== 32) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_DECODE', 'MsgDepositShieldResponse missing 32-byte note_commitment');
  }
  if (newRoot === undefined || newRoot.length !== 32) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_DECODE', 'MsgDepositShieldResponse missing 32-byte new_root');
  }
  return {
    leafIndex,
    noteCommitment: hash32Text(noteCommitment),
    newRoot: hash32Text(newRoot),
    status,
  };
}

export function aminoMsgDepositShield(m: MsgDepositShieldInput): AminoMsg {
  const amount = validateDepositInput(m);
  const value: { [key: string]: AminoJsonValue } = {
    depositor_address: m.depositorAddress,
    amount: { atomic_units: amount },
    note_secret_commitment: base64(m.noteSecretCommitment),
  };
  if (m.encryptedMemo !== undefined && m.encryptedMemo.length > 0) {
    value.encrypted_memo = base64(m.encryptedMemo);
  }
  return { type: SHIELD_AMINO_NAME.depositShield, value };
}

/** shield.v1.MsgWithdrawShield input (direct recipient-signed or Builder-relayed). */
export interface MsgWithdrawShieldInput {
  readonly signerAddress: string;
  readonly recipientAddress: string;
  /** Integer in [1, 2^32 - 1]. */
  readonly circuitVersion: number;
  /** 128-byte compressed BN254 Groth16 proof (A || B || C). */
  readonly proof: Uint8Array;
  readonly merkleRoot: Uint8Array;
  readonly nullifiers: readonly Uint8Array[];
  readonly changeCommitment: Uint8Array;
  /** Fixed denomination in atomic units (positive, uint64). */
  readonly withdrawAmount: string;
  /** Must be "0" when signerAddress equals recipientAddress (a direct withdrawal). */
  readonly relayFee: string;
  readonly changeEncryptedMemo?: Uint8Array;
}

export interface MsgWithdrawShieldResult {
  readonly changeLeafIndex?: bigint;
  readonly newRoot: string;
  readonly status: string;
}

/**
 * Fields every spend message shares (contract §4): a 128-byte proof, a canonical root and
 * pairwise-distinct canonical nullifiers, and a circuit_version in [1, 2^32 - 1].
 */
export function validateShieldSpendCommon(
  circuitVersion: number,
  proof: Uint8Array,
  merkleRoot: Uint8Array,
  nullifiers: readonly Uint8Array[],
): void {
  parseCircuitVersion(circuitVersion);
  if (!(proof instanceof Uint8Array) || proof.length !== SHIELD_PROOF_BYTES) {
    throw invalidShieldMsg(`proof must be ${SHIELD_PROOF_BYTES} bytes`);
  }
  validateCanonicalFrBytes(merkleRoot);
  if (nullifiers.length === 0) throw invalidShieldMsg('at least one nullifier is required');
  const seen = new Set<string>();
  for (const nf of nullifiers) {
    validateCanonicalFrBytes(nf);
    const key = toHex(nf);
    if (seen.has(key)) throw invalidShieldMsg('nullifiers must be pairwise distinct');
    seen.add(key);
  }
}

/** A change commitment is canonical, and an all-zero (no change) one carries no memo. */
export function validateShieldChange(changeCommitment: Uint8Array, changeEncryptedMemo: Uint8Array | undefined): void {
  validateCanonicalFrBytes(changeCommitment);
  if (isZero32(changeCommitment) && changeEncryptedMemo !== undefined && changeEncryptedMemo.length > 0) {
    throw invalidShieldMsg('change_encrypted_memo must be empty when change_commitment is zero');
  }
}

/** Checks a MsgWithdrawShield the way the direct and the relayed paths both need it. */
export function validateMsgWithdrawShield(m: MsgWithdrawShieldInput): { readonly withdrawAmount: string; readonly relayFee: string } {
  const signer = canonicalAccountAddressBytes('signer_address', m.signerAddress);
  const recipient = canonicalAccountAddressBytes('recipient_address', m.recipientAddress);
  validateShieldSpendCommon(m.circuitVersion, m.proof, m.merkleRoot, m.nullifiers);
  validateShieldChange(m.changeCommitment, m.changeEncryptedMemo);
  const withdrawAmount = parseShieldAmount('withdraw_amount', m.withdrawAmount, true);
  const relayFee = parseShieldAmount('relay_fee', m.relayFee);
  // Contract §4.7 / §6: the recipient signing its own withdrawal pays no relay fee.
  if (bytesEqual(signer, recipient) && relayFee !== '0') {
    throw invalidShieldMsg('relay_fee must be 0 when signer_address equals recipient_address');
  }
  return { withdrawAmount, relayFee };
}

export function encodeMsgWithdrawShield(m: MsgWithdrawShieldInput): Uint8Array {
  const { withdrawAmount, relayFee } = validateMsgWithdrawShield(m);
  const w = new ProtoWriter()
    .string(1, m.signerAddress)
    .string(2, m.recipientAddress)
    .uint64(3, BigInt(m.circuitVersion))
    .bytes(4, m.proof)
    .bytes(5, m.merkleRoot);
  for (const nf of m.nullifiers) w.bytes(6, nf);
  w.bytes(7, m.changeCommitment)
    .message(8, encodeAmount(withdrawAmount))
    .message(9, encodeAmount(relayFee));
  if (m.changeEncryptedMemo !== undefined && m.changeEncryptedMemo.length > 0) {
    w.bytes(10, m.changeEncryptedMemo);
  }
  return w.finish();
}

export function decodeMsgWithdrawShieldResponse(data: Uint8Array): MsgWithdrawShieldResult {
  const r = new ProtoReader(data);
  let changeLeafIndex: bigint | undefined;
  let newRoot: Uint8Array | undefined;
  let status = 'MUTATION_STATUS_V1_UNSPECIFIED';
  while (!r.eof) {
    const tag = r.tag();
    switch (tag.field) {
      case 1:
        changeLeafIndex = r.uint64();
        break;
      case 2:
        newRoot = r.bytes();
        break;
      case 3:
        status = mutationStatus(r.uint64());
        break;
      default:
        r.skip(tag.wire);
    }
  }
  if (newRoot === undefined || newRoot.length !== 32) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_DECODE', 'MsgWithdrawShieldResponse missing 32-byte new_root');
  }
  return {
    ...(changeLeafIndex !== undefined ? { changeLeafIndex } : {}),
    newRoot: hash32Text(newRoot),
    status,
  };
}

export function aminoMsgWithdrawShield(m: MsgWithdrawShieldInput): AminoMsg {
  const { withdrawAmount, relayFee } = validateMsgWithdrawShield(m);
  const value: { [key: string]: AminoJsonValue } = {
    signer_address: m.signerAddress,
    recipient_address: m.recipientAddress,
    circuit_version: m.circuitVersion,
    proof: base64(m.proof),
    merkle_root: base64(m.merkleRoot),
    nullifiers: m.nullifiers.map(base64),
    change_commitment: base64(m.changeCommitment),
    withdraw_amount: { atomic_units: withdrawAmount },
    relay_fee: { atomic_units: relayFee },
  };
  if (m.changeEncryptedMemo !== undefined && m.changeEncryptedMemo.length > 0) {
    value.change_encrypted_memo = base64(m.changeEncryptedMemo);
  }
  return { type: SHIELD_AMINO_NAME.withdrawShield, value };
}
