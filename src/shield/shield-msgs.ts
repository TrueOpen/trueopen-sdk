import { canonicalAccountAddressBytes } from '../codec/address';
import { hash32Text } from '../codec/hash32';
import { ProtoReader, ProtoWriter } from '../codec/protobuf';
import { TrueOpenError } from '../errors/errors';
import type { AminoJsonValue, AminoMsg } from '../transport/amino-json';
import { atomicAmount } from '../transport/session-funding';
import { SHIELD_PROOF_BYTES } from './notes';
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

function base64(bytes: Uint8Array): string {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

/** shield.v1.MsgDepositShield input. */
export interface MsgDepositShieldInput {
  readonly depositorAddress: string;
  /** Fixed denomination in atomic units matching ShieldParamsV1.shield_denominations. */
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

export function encodeMsgDepositShield(m: MsgDepositShieldInput): Uint8Array {
  canonicalAccountAddressBytes('depositor_address', m.depositorAddress);
  const amt = atomicAmount(m.amount);
  validateCanonicalFrBytes(m.noteSecretCommitment);
  const w = new ProtoWriter()
    .string(1, m.depositorAddress)
    .message(2, encodeAmount(amt.atomicUnits))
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
  canonicalAccountAddressBytes('depositor_address', m.depositorAddress);
  const amt = atomicAmount(m.amount);
  validateCanonicalFrBytes(m.noteSecretCommitment);
  const value: { [key: string]: AminoJsonValue } = {
    depositor_address: m.depositorAddress,
    amount: { atomic_units: amt.atomicUnits },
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
  readonly circuitVersion: number;
  /** 128-byte compressed BN254 Groth16 proof (A || B || C). */
  readonly proof: Uint8Array;
  readonly merkleRoot: Uint8Array;
  readonly nullifiers: readonly Uint8Array[];
  readonly changeCommitment: Uint8Array;
  readonly withdrawAmount: string;
  readonly relayFee: string;
  readonly changeEncryptedMemo?: Uint8Array;
}

export interface MsgWithdrawShieldResult {
  readonly changeLeafIndex?: bigint;
  readonly newRoot: string;
  readonly status: string;
}

function validateWithdrawInput(m: MsgWithdrawShieldInput): void {
  canonicalAccountAddressBytes('signer_address', m.signerAddress);
  canonicalAccountAddressBytes('recipient_address', m.recipientAddress);
  if (!Number.isInteger(m.circuitVersion) || m.circuitVersion <= 0) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SHIELD_INVALID', 'circuit_version must be positive');
  }
  if (m.proof.length !== SHIELD_PROOF_BYTES) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SHIELD_INVALID', `proof must be ${SHIELD_PROOF_BYTES} bytes`);
  }
  validateCanonicalFrBytes(m.merkleRoot);
  if (m.nullifiers.length === 0) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SHIELD_INVALID', 'at least one nullifier is required');
  }
  for (const nf of m.nullifiers) validateCanonicalFrBytes(nf);
  validateCanonicalFrBytes(m.changeCommitment);
  if (isZero32(m.changeCommitment) && m.changeEncryptedMemo !== undefined && m.changeEncryptedMemo.length > 0) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SHIELD_INVALID', 'change_encrypted_memo must be empty when change_commitment is zero');
  }
}

export function encodeMsgWithdrawShield(m: MsgWithdrawShieldInput): Uint8Array {
  validateWithdrawInput(m);
  const wAmt = atomicAmount(m.withdrawAmount);
  const feeAmt = atomicAmount(m.relayFee);
  const w = new ProtoWriter()
    .string(1, m.signerAddress)
    .string(2, m.recipientAddress)
    .uint64(3, BigInt(m.circuitVersion))
    .bytes(4, m.proof)
    .bytes(5, m.merkleRoot);
  for (const nf of m.nullifiers) w.bytes(6, nf);
  w.bytes(7, m.changeCommitment)
    .message(8, encodeAmount(wAmt.atomicUnits))
    .message(9, encodeAmount(feeAmt.atomicUnits));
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
  validateWithdrawInput(m);
  const wAmt = atomicAmount(m.withdrawAmount);
  const feeAmt = atomicAmount(m.relayFee);
  const value: { [key: string]: AminoJsonValue } = {
    signer_address: m.signerAddress,
    recipient_address: m.recipientAddress,
    circuit_version: m.circuitVersion,
    proof: base64(m.proof),
    merkle_root: base64(m.merkleRoot),
    nullifiers: m.nullifiers.map(base64),
    change_commitment: base64(m.changeCommitment),
    withdraw_amount: { atomic_units: wAmt.atomicUnits },
    relay_fee: { atomic_units: feeAmt.atomicUnits },
  };
  if (m.changeEncryptedMemo !== undefined && m.changeEncryptedMemo.length > 0) {
    value.change_encrypted_memo = base64(m.changeEncryptedMemo);
  }
  return { type: SHIELD_AMINO_NAME.withdrawShield, value };
}
