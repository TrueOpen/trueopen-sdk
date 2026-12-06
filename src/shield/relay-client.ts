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
  ShieldRelayStatusV1,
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
import { AmountSchema } from '../gen/shared/v1/amount_pb';
import type { Amount } from '../gen/shared/v1/amount_pb';
import { SessionKeyGrantV1Schema } from '../gen/task/v1/session_pb';
import { canonicalAccountAddressBytes, canonicalOperatorAddressBytes } from '../codec/address';
import { TrueOpenError } from '../errors/errors';
import type { SessionKeyGrant } from '../transport/task-msgs';
import { validateGrant } from '../transport/task-msgs';
import { toHex } from '../util/bytes';
import { parseShieldAmount } from './notes';
import { isZero32, validateCanonicalFrBytes } from './poseidon';
import { validateMsgWithdrawShield, validateShieldChange, validateShieldSpendCommon } from './shield-msgs';
import type { MsgWithdrawShieldInput } from './shield-msgs';

/** Request of ShieldRelayClient.relayCreateShieldedSession (shield.v1.MsgCreateShieldedSession). */
export interface RelayCreateShieldedSessionParams {
  /** The relaying Builder's account (GetShieldRelayPolicy.relayer_address), bound into the proof. */
  readonly relayerAddress: string;
  /** Integer in [1, 2^32 - 1]. */
  readonly circuitVersion: number;
  /** 128-byte compressed Groth16 proof. */
  readonly proof: Uint8Array;
  readonly merkleRoot: Uint8Array;
  /** Pairwise-distinct canonical nullifiers, one per circuit input. */
  readonly nullifiers: readonly Uint8Array[];
  /** Canonical Fr; all zero means no change, and then changeEncryptedMemo must be empty. */
  readonly changeCommitment: Uint8Array;
  /** Nonzero canonical Fr stored as the session's SHIELD_NOTE refund target. */
  readonly refundOwnerBinding: Uint8Array;
  /** 33-byte compressed secp256k1 key of the one-time owner. */
  readonly ownerPubkey: Uint8Array;
  /** 64-byte compact owner possession proof (signIsolatedSessionOwnerProof). */
  readonly ownerProofSignature: Uint8Array;
  readonly sessionKey?: SessionKeyGrant;
  /** Positive shield denomination. */
  readonly initialDeposit: string;
  readonly adminReserve: string;
  readonly relayFee: string;
  /** Operator address of the initial dispatching Builder. */
  readonly initialBuilder: string;
  readonly changeEncryptedMemo?: Uint8Array;
  readonly refundEncryptedMemo?: Uint8Array;
}

/** Request of ShieldRelayClient.relayDepositShieldedSession (shield.v1.MsgDepositShieldedSession). */
export interface RelayDepositShieldedSessionParams {
  readonly relayerAddress: string;
  readonly circuitVersion: number;
  readonly proof: Uint8Array;
  readonly merkleRoot: Uint8Array;
  readonly nullifiers: readonly Uint8Array[];
  readonly changeCommitment: Uint8Array;
  /** 32-byte session id. */
  readonly sessionId: Uint8Array;
  /** Positive shield denomination. */
  readonly depositAmount: string;
  readonly relayFee: string;
  readonly changeEncryptedMemo?: Uint8Array;
}

/** Request of ShieldRelayClient.relayMergeSplitShield (shield.v1.MsgMergeSplitShield). */
export interface RelayMergeSplitShieldParams {
  readonly relayerAddress: string;
  readonly circuitVersion: number;
  readonly proof: Uint8Array;
  readonly merkleRoot: Uint8Array;
  readonly nullifiers: readonly Uint8Array[];
  /** Canonical Fr per circuit output; all-zero slots are unused, at least one must be nonzero. */
  readonly outputCommitments: readonly Uint8Array[];
  readonly relayFee: string;
  /** Empty/omitted, or one per output (empty for an all-zero output). */
  readonly encryptedMemos?: readonly Uint8Array[];
}

/** Request of ShieldRelayClient.relayWithdrawShield: the same fields as MsgWithdrawShieldInput. */
export type RelayWithdrawShieldParams = MsgWithdrawShieldInput;

/** Error code of a relay answer with SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK. */
export const SHIELD_RELAY_REJECTED_PRECHECK = 'SHIELD_RELAY_REJECTED_PRECHECK';
/** Error code of a relay answer with SHIELD_RELAY_STATUS_V1_REJECTED_CHAIN. */
export const SHIELD_RELAY_REJECTED_CHAIN = 'SHIELD_RELAY_REJECTED_CHAIN';
/** Error code of a relay answer with an unspecified or unknown relay_status. */
export const SHIELD_RELAY_STATUS_INVALID = 'SHIELD_RELAY_STATUS_INVALID';

/**
 * Client for nexus.v1.ShieldRelayService, the unauthenticated Builder relay for shielded pool
 * transactions. The service is native gRPC only: on Node, build the transport with
 * `shieldRelayTransport` from `trueopen-sdk/node` (HTTP/2 gRPC with the on-chain TLS pin).
 *
 * The client adds no headers or credentials of its own -- a request carries only the message
 * fields -- so nothing in it names a wallet. Whatever the transport adds is still sent:
 * `shieldRelayTransport` adds only the gRPC protocol headers, but a transport with interceptors
 * that attach credentials would undo that. Network-level privacy (the client's IP address) is
 * outside this contract.
 *
 * Inputs are checked like the direct encoders before anything is sent. A relay answer with
 * status SUBMITTED or COMMITTED is returned; REJECTED_PRECHECK, REJECTED_CHAIN and an
 * unspecified/unknown status throw TrueOpenError (SHIELD_RELAY_REJECTED_PRECHECK,
 * SHIELD_RELAY_REJECTED_CHAIN, SHIELD_RELAY_STATUS_INVALID) with the relay's code, reason and
 * tx hash in `details`. The reason text is the Builder's and not trusted.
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
    params: RelayCreateShieldedSessionParams,
    signal?: AbortSignal,
  ): Promise<RelayCreateShieldedSessionResponse> {
    canonicalAccountAddressBytes('relayer_address', params.relayerAddress);
    validateShieldSpendCommon(params.circuitVersion, params.proof, params.merkleRoot, params.nullifiers);
    validateShieldChange(params.changeCommitment, params.changeEncryptedMemo);
    validateCanonicalFrBytes(params.refundOwnerBinding);
    if (isZero32(params.refundOwnerBinding)) throw invalidRelay('refund_owner_binding must be nonzero');
    if (
      !(params.ownerPubkey instanceof Uint8Array) ||
      params.ownerPubkey.length !== 33 ||
      (params.ownerPubkey[0] !== 0x02 && params.ownerPubkey[0] !== 0x03)
    ) {
      throw invalidRelay('owner_pubkey must be a 33-byte compressed secp256k1 public key');
    }
    if (!(params.ownerProofSignature instanceof Uint8Array) || params.ownerProofSignature.length !== 64) {
      throw invalidRelay('owner_proof_signature must be 64 bytes');
    }
    if (params.sessionKey !== undefined) validateGrant(params.sessionKey);
    canonicalOperatorAddressBytes('initial_builder', params.initialBuilder);
    const msg = create(MsgCreateShieldedSessionSchema, {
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
      initialDeposit: amount('initial_deposit', params.initialDeposit, true),
      adminReserve: amount('admin_reserve', params.adminReserve, true),
      relayFee: amount('relay_fee', params.relayFee),
      initialBuilder: params.initialBuilder,
      changeEncryptedMemo: params.changeEncryptedMemo ?? new Uint8Array(0),
      refundEncryptedMemo: params.refundEncryptedMemo ?? new Uint8Array(0),
    });
    return checkRelayStatus(
      'RelayCreateShieldedSession',
      await this.rpc.relayCreateShieldedSession(
        create(RelayCreateShieldedSessionRequestSchema, { msg }),
        signal !== undefined ? { signal } : undefined,
      ),
    );
  }

  async relayDepositShieldedSession(
    params: RelayDepositShieldedSessionParams,
    signal?: AbortSignal,
  ): Promise<RelayDepositShieldedSessionResponse> {
    canonicalAccountAddressBytes('relayer_address', params.relayerAddress);
    validateShieldSpendCommon(params.circuitVersion, params.proof, params.merkleRoot, params.nullifiers);
    validateShieldChange(params.changeCommitment, params.changeEncryptedMemo);
    if (!(params.sessionId instanceof Uint8Array) || params.sessionId.length !== 32) {
      throw invalidRelay('session_id must be 32 bytes');
    }
    const msg = create(MsgDepositShieldedSessionSchema, {
      relayerAddress: params.relayerAddress,
      circuitVersion: params.circuitVersion,
      proof: params.proof,
      merkleRoot: params.merkleRoot,
      nullifiers: [...params.nullifiers],
      changeCommitment: params.changeCommitment,
      sessionId: params.sessionId,
      depositAmount: amount('deposit_amount', params.depositAmount, true),
      relayFee: amount('relay_fee', params.relayFee),
      changeEncryptedMemo: params.changeEncryptedMemo ?? new Uint8Array(0),
    });
    return checkRelayStatus(
      'RelayDepositShieldedSession',
      await this.rpc.relayDepositShieldedSession(
        create(RelayDepositShieldedSessionRequestSchema, { msg }),
        signal !== undefined ? { signal } : undefined,
      ),
    );
  }

  async relayMergeSplitShield(
    params: RelayMergeSplitShieldParams,
    signal?: AbortSignal,
  ): Promise<RelayMergeSplitShieldResponse> {
    canonicalAccountAddressBytes('relayer_address', params.relayerAddress);
    validateShieldSpendCommon(params.circuitVersion, params.proof, params.merkleRoot, params.nullifiers);
    const memos = params.encryptedMemos ?? [];
    if (memos.length !== 0 && memos.length !== params.outputCommitments.length) {
      throw invalidRelay('encrypted_memos must be empty or match output_commitments length');
    }
    let nonzero = 0;
    params.outputCommitments.forEach((cm, i) => {
      validateCanonicalFrBytes(cm);
      if (!isZero32(cm)) nonzero++;
      else if (memos.length !== 0 && memos[i]!.length !== 0) {
        throw invalidRelay(`encrypted_memos[${i}] must be empty for an all-zero output commitment`);
      }
    });
    if (nonzero === 0) throw invalidRelay('at least one output commitment must be nonzero');
    const msg = create(MsgMergeSplitShieldSchema, {
      relayerAddress: params.relayerAddress,
      circuitVersion: params.circuitVersion,
      proof: params.proof,
      merkleRoot: params.merkleRoot,
      nullifiers: [...params.nullifiers],
      outputCommitments: [...params.outputCommitments],
      relayFee: amount('relay_fee', params.relayFee),
      encryptedMemos: [...memos],
    });
    return checkRelayStatus(
      'RelayMergeSplitShield',
      await this.rpc.relayMergeSplitShield(
        create(RelayMergeSplitShieldRequestSchema, { msg }),
        signal !== undefined ? { signal } : undefined,
      ),
    );
  }

  async relayWithdrawShield(
    params: RelayWithdrawShieldParams,
    signal?: AbortSignal,
  ): Promise<RelayWithdrawShieldResponse> {
    const { withdrawAmount, relayFee } = validateMsgWithdrawShield(params);
    const msg = create(MsgWithdrawShieldSchema, {
      signerAddress: params.signerAddress,
      recipientAddress: params.recipientAddress,
      circuitVersion: params.circuitVersion,
      proof: params.proof,
      merkleRoot: params.merkleRoot,
      nullifiers: [...params.nullifiers],
      changeCommitment: params.changeCommitment,
      withdrawAmount: create(AmountSchema, { atomicUnits: withdrawAmount }),
      relayFee: create(AmountSchema, { atomicUnits: relayFee }),
      changeEncryptedMemo: params.changeEncryptedMemo ?? new Uint8Array(0),
    });
    return checkRelayStatus(
      'RelayWithdrawShield',
      await this.rpc.relayWithdrawShield(
        create(RelayWithdrawShieldRequestSchema, { msg }),
        signal !== undefined ? { signal } : undefined,
      ),
    );
  }
}

function invalidRelay(why: string): TrueOpenError {
  return new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SHIELD_INVALID', `shielded pool: ${why}`);
}

function amount(field: string, value: string, positive = false): Amount {
  return create(AmountSchema, { atomicUnits: parseShieldAmount(field, value, positive) });
}

/** Returns a SUBMITTED / COMMITTED relay answer and throws on every other status. */
function checkRelayStatus<T extends { relayStatus: ShieldRelayStatusV1; code: number; reason: string; txHash?: Uint8Array | undefined }>(
  method: string,
  res: T,
): T {
  if (res.relayStatus === ShieldRelayStatusV1.SUBMITTED || res.relayStatus === ShieldRelayStatusV1.COMMITTED) return res;
  const details = {
    relayStatus: ShieldRelayStatusV1[res.relayStatus] ?? res.relayStatus,
    code: res.code,
    reason: res.reason,
    ...(res.txHash !== undefined ? { txHash: `0x${toHex(res.txHash)}` } : {}),
  };
  const said = `code ${res.code}: ${JSON.stringify(res.reason)}`;
  switch (res.relayStatus) {
    case ShieldRelayStatusV1.REJECTED_PRECHECK:
      // Refused by this Builder before broadcast (rate limit, policy, root, nullifier, proof):
      // nothing reached the chain, and another Builder may accept the same request.
      throw new TrueOpenError('NEXUS_INGRESS', SHIELD_RELAY_REJECTED_PRECHECK, `${method} rejected by the relay precheck (${said})`, {
        switchSource: true,
        category: 'invalid',
        details,
      });
    case ShieldRelayStatusV1.REJECTED_CHAIN:
      // Broadcast and refused in CheckTx or execution; the nullifiers were not spent.
      throw new TrueOpenError('CHAIN_REJECT', SHIELD_RELAY_REJECTED_CHAIN, `${method} rejected by the chain (${said})`, {
        category: 'chain-rejected',
        details,
      });
    default:
      throw new TrueOpenError('NEXUS_INGRESS', SHIELD_RELAY_STATUS_INVALID, `${method} returned relay_status ${String(details.relayStatus)} (${said})`, {
        switchSource: true,
        category: 'internal',
        details,
      });
  }
}
