export {
  BN254_FR_MODULUS,
  SHIELD_FIELD_BYTES,
  isZero32,
  bytesToCanonicalFr,
  validateCanonicalFrBytes,
  frToBytes32,
  uint64ToFrBytes,
  addressToFrBytes,
  bytes32ToFr253,
  poseidonHashBigInts,
  poseidonHashBytes,
} from './poseidon';
export {
  SHIELD_MERKLE_DEPTH,
  SHIELD_PROOF_BYTES,
  DOMAIN_SPEND_PK,
  DOMAIN_NULLIFIER_KEY,
  DOMAIN_NOTE_SECRET,
  DOMAIN_NULLIFIER,
  SHIELD_CREATE_SESSION_BINDING_DOMAIN,
  SHIELD_DEPOSIT_SESSION_BINDING_DOMAIN,
  SHIELD_MERGE_SPLIT_BINDING_DOMAIN,
  SHIELD_WITHDRAW_BINDING_DOMAIN,
  SHIELD_REFUND_SALT_DOMAIN,
  generateShieldSpendSecret,
  generateNoteRandomness,
  deriveShieldKeys,
  deriveNoteSecret,
  deriveOwnerBinding,
  deriveNoteCommitment,
  deriveNullifier,
  shieldZeroHashes,
  ShieldMerkleTree,
  verifyShieldMerkleProof,
  shieldCreateSessionBindingV1,
  shieldDepositSessionBindingV1,
  shieldMergeSplitBindingV1,
  shieldWithdrawBindingV1,
  shieldRefundSaltV1,
} from './notes';
export type {
  ShieldKeyMaterial,
  ShieldMerkleProof,
  ShieldHashAndFr,
  ShieldCreateSessionBindingInput,
  ShieldDepositSessionBindingInput,
  ShieldMergeSplitBindingInput,
  ShieldWithdrawBindingInput,
} from './notes';
export {
  SHIELD_TYPE_URL,
  SHIELD_AMINO_NAME,
  encodeMsgDepositShield,
  decodeMsgDepositShieldResponse,
  aminoMsgDepositShield,
  encodeMsgWithdrawShield,
  decodeMsgWithdrawShieldResponse,
  aminoMsgWithdrawShield,
} from './shield-msgs';
export type {
  MsgDepositShieldInput,
  MsgDepositShieldResult,
  MsgWithdrawShieldInput,
  MsgWithdrawShieldResult,
} from './shield-msgs';
export { ShieldRelayClient } from './relay-client';
export { ShieldRestReader } from './rest-reader';
export {
  BN254_FP_MODULUS,
  encodeSnarkjsProofToGnark128,
  encodeSnarkjsVkToGnarkBytes,
  buildCreateSessionWitness,
  buildDepositSessionWitness,
  buildMergeSplitWitness,
  buildWithdrawWitness,
  proveShieldWithSnarkjs,
} from './groth16';
export type {
  SnarkjsGroth16Proof,
  SnarkjsVerifyingKey,
  SnarkjsGroth16Prover,
  ShieldProofResult,
  ShieldWitnessInputNote,
  ShieldWitnessOutputNote,
  CreateSessionWitnessParams,
  DepositSessionWitnessParams,
  MergeSplitWitnessParams,
  WithdrawWitnessParams,
} from './groth16';
export type {
  ShieldParamsView,
  ShieldPoolStatusView,
  ShieldRefundProvenanceView,
  ShieldNoteLeafView,
  ShieldNotesPageView,
  ShieldMerkleProofView,
  ShieldRootHistoryView,
  ShieldNullifierView,
  ShieldRestReaderOptions,
} from './rest-reader';
export { ShieldRelayStatusV1 } from '../gen/nexus/v1/shield_relay_pb.js';
export {
  ShieldCircuitKindV1,
  ShieldCircuitStatusV1,
  ShieldProofSystemV1,
} from '../gen/shield/v1/shield_pb.js';
