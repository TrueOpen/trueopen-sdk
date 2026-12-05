import { create } from '@bufbuild/protobuf';
import { createClient } from '@connectrpc/connect';
import type { Client, Transport } from '@connectrpc/connect';
import {
  GetShieldRelayPolicyRequestSchema,
  RelayCreateShieldedSessionRequestSchema,
  RelayDepositShieldedSessionRequestSchema,
  RelayMergeSplitShieldRequestSchema,
  RelayWithdrawShieldRequestSchema,
  ShieldRelayService,
} from '../gen/nexus/v1/shield_relay_pb';
import type {
  GetShieldRelayPolicyResponse,
  RelayCreateShieldedSessionResponse,
  RelayDepositShieldedSessionResponse,
  RelayMergeSplitShieldResponse,
  RelayWithdrawShieldResponse,
} from '../gen/nexus/v1/shield_relay_pb';
import {
  MsgCreateShieldedSessionSchema,
  MsgDepositShieldedSessionSchema,
  MsgMergeSplitShieldSchema,
  MsgWithdrawShieldSchema,
} from '../gen/shield/v1/msg_pb';
import type {
  MsgCreateShieldedSession,
  MsgDepositShieldedSession,
  MsgMergeSplitShield,
  MsgWithdrawShield,
} from '../gen/shield/v1/msg_pb';
import { AmountSchema } from '../gen/shared/v1/amount_pb';
import { SessionKeyGrantV1Schema } from '../gen/task/v1/session_pb';
import { TrueOpenError } from '../errors/errors';
import type { SessionKeyGrant } from '../transport/task-msgs';
import { SHIELD_PROOF_BYTES } from './notes';
import { validateCanonicalFrBytes } from './poseidon';

/**
 * Unauthenticated native-gRPC client for nexus.v1.ShieldRelayService.
 *
 * Intentionally sends no wallet authentication headers so CreateShieldedSession,
 * DepositShieldedSession, and MergeSplitShield requests cannot be linked to a
 * user wallet by the Builder relayer.
 */
export class ShieldRelayClient {
  private readonly rpc: Client<typeof ShieldRelayService>;

  constructor(transport: Transport) {
    this.rpc = createClient(ShieldRelayService, transport);
  }

  async getPolicy(signal?: AbortSignal): Promise<GetShieldRelayPolicyResponse> {
    return this.rpc.getShieldRelayPolicy(
      create(GetShieldRelayPolicyRequestSchema, {}),
      signal !== undefined ? { signal } : undefined,
    );
  }

  async relayCreateShieldedSession(
    params: {
      readonly relayerAddress: string;
      readonly circuitVersion: number;
      readonly proof: Uint8Array;
      readonly merkleRoot: Uint8Array;
      readonly nullifiers: readonly Uint8Array[];
      readonly changeCommitment: Uint8Array;
      readonly refundOwnerBinding: Uint8Array;
      readonly ownerPubkey: Uint8Array;
      readonly ownerProofSignature: Uint8Array;
      readonly sessionKey?: SessionKeyGrant;
      readonly initialDeposit: string;
      readonly adminReserve: string;
      readonly relayFee: string;
      readonly initialBuilder: string;
      readonly changeEncryptedMemo?: Uint8Array;
      readonly refundEncryptedMemo?: Uint8Array;
    },
    signal?: AbortSignal,
  ): Promise<RelayCreateShieldedSessionResponse> {
    validateCommonRelayFields(params.proof, params.merkleRoot, params.nullifiers);
    validateCanonicalFrBytes(params.changeCommitment);
    validateCanonicalFrBytes(params.refundOwnerBinding);
    const msg: MsgCreateShieldedSession = create(MsgCreateShieldedSessionSchema, {
      relayerAddress: params.relayerAddress,
      circuitVersion: params.circuitVersion,
      proof: params.proof,
      merkleRoot: params.merkleRoot,
      nullifiers: [...params.nullifiers],
      changeCommitment: params.changeCommitment,
      refundOwnerBinding: params.refundOwnerBinding,
      ownerPubkey: params.ownerPubkey,
      ownerProofSignature: params.ownerProofSignature,
      sessionKey:
        params.sessionKey !== undefined
          ? create(SessionKeyGrantV1Schema, {
              sessionKey: params.sessionKey.sessionKey,
              expiryHeight: params.sessionKey.expiryHeight,
              spendCap: create(AmountSchema, { atomicUnits: params.sessionKey.spendCap }),
            })
          : undefined,
      initialDeposit: create(AmountSchema, { atomicUnits: params.initialDeposit }),
      adminReserve: create(AmountSchema, { atomicUnits: params.adminReserve }),
      relayFee: create(AmountSchema, { atomicUnits: params.relayFee }),
      initialBuilder: params.initialBuilder,
      changeEncryptedMemo: params.changeEncryptedMemo ?? new Uint8Array(0),
      refundEncryptedMemo: params.refundEncryptedMemo ?? new Uint8Array(0),
    });
    return this.rpc.relayCreateShieldedSession(
      create(RelayCreateShieldedSessionRequestSchema, { msg }),
      signal !== undefined ? { signal } : undefined,
    );
  }

  async relayDepositShieldedSession(
    params: {
      readonly relayerAddress: string;
      readonly circuitVersion: number;
      readonly proof: Uint8Array;
      readonly merkleRoot: Uint8Array;
      readonly nullifiers: readonly Uint8Array[];
      readonly changeCommitment: Uint8Array;
      readonly sessionId: Uint8Array;
      readonly depositAmount: string;
      readonly relayFee: string;
      readonly changeEncryptedMemo?: Uint8Array;
    },
    signal?: AbortSignal,
  ): Promise<RelayDepositShieldedSessionResponse> {
    validateCommonRelayFields(params.proof, params.merkleRoot, params.nullifiers);
    validateCanonicalFrBytes(params.changeCommitment);
    if (params.sessionId.length !== 32) {
      throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SHIELD_INVALID', 'session_id must be 32 bytes');
    }
    const msg: MsgDepositShieldedSession = create(MsgDepositShieldedSessionSchema, {
      relayerAddress: params.relayerAddress,
      circuitVersion: params.circuitVersion,
      proof: params.proof,
      merkleRoot: params.merkleRoot,
      nullifiers: [...params.nullifiers],
      changeCommitment: params.changeCommitment,
      sessionId: params.sessionId,
      depositAmount: create(AmountSchema, { atomicUnits: params.depositAmount }),
      relayFee: create(AmountSchema, { atomicUnits: params.relayFee }),
      changeEncryptedMemo: params.changeEncryptedMemo ?? new Uint8Array(0),
    });
    return this.rpc.relayDepositShieldedSession(
      create(RelayDepositShieldedSessionRequestSchema, { msg }),
      signal !== undefined ? { signal } : undefined,
    );
  }

  async relayMergeSplitShield(
    params: {
      readonly relayerAddress: string;
      readonly circuitVersion: number;
      readonly proof: Uint8Array;
      readonly merkleRoot: Uint8Array;
      readonly nullifiers: readonly Uint8Array[];
      readonly outputCommitments: readonly Uint8Array[];
      readonly relayFee: string;
      readonly encryptedMemos?: readonly Uint8Array[];
    },
    signal?: AbortSignal,
  ): Promise<RelayMergeSplitShieldResponse> {
    validateCommonRelayFields(params.proof, params.merkleRoot, params.nullifiers);
    for (const cm of params.outputCommitments) validateCanonicalFrBytes(cm);
    const msg: MsgMergeSplitShield = create(MsgMergeSplitShieldSchema, {
      relayerAddress: params.relayerAddress,
      circuitVersion: params.circuitVersion,
      proof: params.proof,
      merkleRoot: params.merkleRoot,
      nullifiers: [...params.nullifiers],
      outputCommitments: [...params.outputCommitments],
      relayFee: create(AmountSchema, { atomicUnits: params.relayFee }),
      encryptedMemos: params.encryptedMemos ? [...params.encryptedMemos] : [],
    });
    return this.rpc.relayMergeSplitShield(
      create(RelayMergeSplitShieldRequestSchema, { msg }),
      signal !== undefined ? { signal } : undefined,
    );
  }

  async relayWithdrawShield(
    params: {
      readonly signerAddress: string;
      readonly recipientAddress: string;
      readonly circuitVersion: number;
      readonly proof: Uint8Array;
      readonly merkleRoot: Uint8Array;
      readonly nullifiers: readonly Uint8Array[];
      readonly changeCommitment: Uint8Array;
      readonly withdrawAmount: string;
      readonly relayFee: string;
      readonly changeEncryptedMemo?: Uint8Array;
    },
    signal?: AbortSignal,
  ): Promise<RelayWithdrawShieldResponse> {
    validateCommonRelayFields(params.proof, params.merkleRoot, params.nullifiers);
    validateCanonicalFrBytes(params.changeCommitment);
    const msg: MsgWithdrawShield = create(MsgWithdrawShieldSchema, {
      signerAddress: params.signerAddress,
      recipientAddress: params.recipientAddress,
      circuitVersion: params.circuitVersion,
      proof: params.proof,
      merkleRoot: params.merkleRoot,
      nullifiers: [...params.nullifiers],
      changeCommitment: params.changeCommitment,
      withdrawAmount: create(AmountSchema, { atomicUnits: params.withdrawAmount }),
      relayFee: create(AmountSchema, { atomicUnits: params.relayFee }),
      changeEncryptedMemo: params.changeEncryptedMemo ?? new Uint8Array(0),
    });
    return this.rpc.relayWithdrawShield(
      create(RelayWithdrawShieldRequestSchema, { msg }),
      signal !== undefined ? { signal } : undefined,
    );
  }
}

function validateCommonRelayFields(
  proof: Uint8Array,
  merkleRoot: Uint8Array,
  nullifiers: readonly Uint8Array[],
): void {
  if (proof.length !== SHIELD_PROOF_BYTES) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SHIELD_INVALID', `proof must be ${SHIELD_PROOF_BYTES} bytes`);
  }
  validateCanonicalFrBytes(merkleRoot);
  if (nullifiers.length === 0) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SHIELD_INVALID', 'at least one nullifier is required');
  }
  for (const nf of nullifiers) validateCanonicalFrBytes(nf);
}
