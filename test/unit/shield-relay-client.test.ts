import { create } from '@bufbuild/protobuf';
import { createRouterTransport } from '@connectrpc/connect';
import { bech32 } from '@scure/base';
import { describe, expect, it } from 'vitest';
import {
  RelayCreateShieldedSessionResponseSchema,
  RelayDepositShieldedSessionResponseSchema,
  RelayMergeSplitShieldResponseSchema,
  RelayWithdrawShieldResponseSchema,
  ShieldRelayService,
} from '../../src/gen/nexus/v1/shield_relay_pb';
import type { RelayMergeSplitShieldRequest } from '../../src/gen/nexus/v1/shield_relay_pb';
import {
  SHIELD_RELAY_REJECTED_CHAIN,
  SHIELD_RELAY_REJECTED_PRECHECK,
  SHIELD_RELAY_STATUS_INVALID,
  ShieldRelayClient,
  ShieldRelayStatusV1,
  frToBytes32,
} from '../../src/shield/index';
import type { RelayCreateShieldedSessionParams, RelayMergeSplitShieldParams, RelayWithdrawShieldParams } from '../../src/shield/index';

const addr = (byte: number): string => bech32.encode('trueopen', bech32.toWords(new Uint8Array(20).fill(byte)));
const code = (c: string) => expect.objectContaining({ code: c });
const CM = frToBytes32(123456789n);
const CM2 = frToBytes32(987654321n);
const ROOT = frToBytes32(42n);
const NF = frToBytes32(7n);
const NF2 = frToBytes32(8n);
const ZERO = new Uint8Array(32);
const RELAYER = addr(0x11);

const createParams: RelayCreateShieldedSessionParams = {
  relayerAddress: RELAYER,
  circuitVersion: 1,
  proof: new Uint8Array(128).fill(0x80),
  merkleRoot: ROOT,
  nullifiers: [NF],
  changeCommitment: ZERO,
  refundOwnerBinding: CM,
  ownerPubkey: new Uint8Array(33).fill(0x02),
  ownerProofSignature: new Uint8Array(64).fill(0x01),
  initialDeposit: '1000000',
  adminReserve: '50000',
  relayFee: '10000',
  initialBuilder: addr(0x22),
};
const mergeParams: RelayMergeSplitShieldParams = {
  relayerAddress: RELAYER, circuitVersion: 3, proof: new Uint8Array(128).fill(0x80), merkleRoot: ROOT, nullifiers: [NF, NF2],
  outputCommitments: [CM, CM2], relayFee: '1000',
};
const withdrawParams: RelayWithdrawShieldParams = {
  signerAddress: RELAYER, recipientAddress: addr(0x33), circuitVersion: 4, proof: new Uint8Array(128).fill(0x80), merkleRoot: ROOT,
  nullifiers: [NF], changeCommitment: ZERO, withdrawAmount: '10000000', relayFee: '1000',
};

/** A relay that answers every call with `status`, recording what reached it. */
function relay(status: ShieldRelayStatusV1, seen: string[] = [], merge: RelayMergeSplitShieldRequest[] = []): ShieldRelayClient {
  const common = { relayStatus: status, code: status === ShieldRelayStatusV1.REJECTED_CHAIN ? 13 : 0, reason: 'nope', txHash: new Uint8Array(32).fill(0xab) };
  return new ShieldRelayClient(createRouterTransport(({ service }) => {
    service(ShieldRelayService, {
      relayCreateShieldedSession() {
        seen.push('create');
        return create(RelayCreateShieldedSessionResponseSchema, common);
      },
      relayDepositShieldedSession() {
        seen.push('deposit');
        return create(RelayDepositShieldedSessionResponseSchema, common);
      },
      relayMergeSplitShield(req) {
        seen.push('merge');
        merge.push(req);
        return create(RelayMergeSplitShieldResponseSchema, common);
      },
      relayWithdrawShield() {
        seen.push('withdraw');
        return create(RelayWithdrawShieldResponseSchema, common);
      },
    });
  }));
}

describe('ShieldRelayClient input checks', () => {
  it('refuses invalid create-session inputs before sending anything', async () => {
    const seen: string[] = [];
    const client = relay(ShieldRelayStatusV1.COMMITTED, seen);
    for (const bad of [
      { relayerAddress: 'trueopen1notanaddress' },
      { circuitVersion: 0 },
      { circuitVersion: 2 ** 32 },
      { ownerPubkey: new Uint8Array(32).fill(2) },
      { ownerPubkey: new Uint8Array(33).fill(4) },
      { ownerProofSignature: new Uint8Array(65) },
      { refundOwnerBinding: ZERO },
      { initialDeposit: '0' },
      { adminReserve: '0' },
      { adminReserve: '-1' },
      { relayFee: '18446744073709551616' },
      { sessionKey: { sessionKey: new Uint8Array(20), expiryHeight: 10n, spendCap: '0' } },
      { initialBuilder: 'nope' },
      { changeEncryptedMemo: new Uint8Array([1]) },
      { nullifiers: [NF, NF] },
      { proof: new Uint8Array(64) },
    ] as Partial<RelayCreateShieldedSessionParams>[]) {
      await expect(client.relayCreateShieldedSession({ ...createParams, ...bad }), JSON.stringify(Object.keys(bad))).rejects.toThrow();
    }
    expect(seen).toEqual([]);
    await client.relayCreateShieldedSession({ ...createParams, sessionKey: { sessionKey: new Uint8Array(20).fill(0xdd), expiryHeight: 10n, spendCap: '0' } });
    expect(seen).toEqual(['create']);
  });

  it('merge-split: memo count, empty memos for zero outputs, at least one nonzero output; memos may be omitted', async () => {
    const seen: string[] = [];
    const reqs: RelayMergeSplitShieldRequest[] = [];
    const client = relay(ShieldRelayStatusV1.SUBMITTED, seen, reqs);
    await expect(client.relayMergeSplitShield({ ...mergeParams, encryptedMemos: [new Uint8Array([1])] })).rejects.toThrow(code('SDK_LOCAL_SHIELD_INVALID'));
    await expect(client.relayMergeSplitShield({ ...mergeParams, outputCommitments: [ZERO, ZERO] })).rejects.toThrow(/nonzero/);
    await expect(client.relayMergeSplitShield({ ...mergeParams, outputCommitments: [CM, ZERO], encryptedMemos: [new Uint8Array([1]), new Uint8Array([2])] })).rejects.toThrow(/all-zero/);
    expect(seen).toEqual([]);
    await client.relayMergeSplitShield({ ...mergeParams, outputCommitments: [CM, ZERO] });
    expect(reqs[0]!.msg!.encryptedMemos).toEqual([]);
    expect(reqs[0]!.msg!.outputCommitments).toHaveLength(2);
  });

  it('withdraw and deposit share the direct encoder checks', async () => {
    const seen: string[] = [];
    const client = relay(ShieldRelayStatusV1.COMMITTED, seen);
    await expect(client.relayWithdrawShield({ ...withdrawParams, withdrawAmount: '0' })).rejects.toThrow(/positive/);
    await expect(client.relayWithdrawShield({ ...withdrawParams, recipientAddress: RELAYER })).rejects.toThrow(/relay_fee must be 0/);
    await expect(client.relayDepositShieldedSession({ ...withdrawParams, relayerAddress: RELAYER, sessionId: new Uint8Array(31), depositAmount: '1', relayFee: '0' })).rejects.toThrow(/session_id/);
    expect(seen).toEqual([]);
  });
});

describe('ShieldRelayClient relay_status mapping', () => {
  it('returns SUBMITTED and COMMITTED answers', async () => {
    expect((await relay(ShieldRelayStatusV1.SUBMITTED).relayWithdrawShield(withdrawParams)).relayStatus).toBe(ShieldRelayStatusV1.SUBMITTED);
    expect((await relay(ShieldRelayStatusV1.COMMITTED).relayMergeSplitShield(mergeParams)).relayStatus).toBe(ShieldRelayStatusV1.COMMITTED);
  });

  it('throws REJECTED_PRECHECK, REJECTED_CHAIN and unspecified statuses as TrueOpenError with the relay details', async () => {
    await expect(relay(ShieldRelayStatusV1.REJECTED_PRECHECK).relayCreateShieldedSession(createParams)).rejects.toThrow(
      expect.objectContaining({ code: SHIELD_RELAY_REJECTED_PRECHECK, family: 'NEXUS_INGRESS', switchSource: true, details: expect.objectContaining({ reason: 'nope' }) }),
    );
    await expect(relay(ShieldRelayStatusV1.REJECTED_CHAIN).relayWithdrawShield(withdrawParams)).rejects.toThrow(
      expect.objectContaining({
        code: SHIELD_RELAY_REJECTED_CHAIN, family: 'CHAIN_REJECT', category: 'chain-rejected',
        details: expect.objectContaining({ code: 13, txHash: `0x${'ab'.repeat(32)}` }),
      }),
    );
    await expect(relay(ShieldRelayStatusV1.UNSPECIFIED).relayMergeSplitShield(mergeParams)).rejects.toThrow(code(SHIELD_RELAY_STATUS_INVALID));
    await expect(relay(99 as ShieldRelayStatusV1).relayMergeSplitShield(mergeParams)).rejects.toThrow(code(SHIELD_RELAY_STATUS_INVALID));
  });
});
