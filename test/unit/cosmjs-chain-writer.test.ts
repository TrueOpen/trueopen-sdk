import { bech32 } from '@scure/base';
import { describe, it, expect } from 'vitest';
import type { EncodeObject } from '@cosmjs/proto-signing';
import { BroadcastTxError } from '@cosmjs/stargate';
import type { IndexedTx, StdFee } from '@cosmjs/stargate';
import { CosmjsChainWriter, DEFAULT_STARTUP_RETRY } from '../../src/transport/cosmjs-chain-writer';
import type { TxBroadcaster } from '../../src/transport/cosmjs-chain-writer';
import { ProtoWriter } from '../../src/codec/protobuf';
import { TYPE_URL } from '../../src/transport/task-msgs';
import { TrueOpenError } from '../../src/errors/errors';
import { fromHex } from '../../src/util/bytes';

const SESSION_HEX = '33530796a5c450a2c5264ec40d1eeabf0e581d3f84dc09b45c35ac8259f4706a';
const TASK_HEX = '0c57743effab15ce41ad3f75e0b190774e544c2ce20f1dd701298f89cfc83e35';
// The SDK's Hash32 text form of the same bytes (ADR-0034).
const SESSION_ID = `0x${SESSION_HEX}`;
const TASK_ID = `0x${TASK_HEX}`;

function indexedTx(typeUrl: string, value: Uint8Array, code = 0, rawLog = ''): IndexedTx {
  return {
    code, height: 1, txIndex: 0, hash: 'H', events: [], rawLog,
    tx: new Uint8Array(), gasUsed: 1n, gasWanted: 1n, msgResponses: [{ typeUrl, value }],
  } as unknown as IndexedTx;
}

/**
 * Counts broadcasts separately from lookups, because the whole point of the split is that
 * the first is called once and the second may be called many times.
 */
class FakeBroadcaster implements TxBroadcaster {
  last?: { signer: string; messages: readonly EncodeObject[] };
  broadcasts = 0;
  lookups = 0;
  /** Lookups that return null before the tx is "included"; then `resp` is returned. */
  constructor(private readonly resp: IndexedTx, private readonly pendingLookups = 0, private readonly lookupFailures = 0) {}
  async signAndBroadcastSync(signer: string, messages: readonly EncodeObject[]): Promise<string> {
    this.broadcasts += 1;
    this.last = { signer, messages };
    return 'TXHASH';
  }
  async getTx(): Promise<IndexedTx | null> {
    this.lookups += 1;
    if (this.lookups <= this.lookupFailures) throw new Error('socket hang up');
    if (this.lookups <= this.lookupFailures + this.pendingLookups) return null;
    return this.resp;
  }
}

/** Nothing in these tests should spend real time asleep. */
const instant = { attempts: 30, intervalMs: 0, sleep: async () => {} };
const BUILDER = bech32.encode('trueopen', bech32.toWords(new Uint8Array(20).fill(9)));

const fee: StdFee = { amount: [{ denom: 'utrueopen', amount: '1' }], gas: '200000' };

describe('CosmjsChainWriter: a node that has just started', () => {
  const STARTING = new BroadcastTxError(20, 'sdk', 'the node has just started and takes transactions after its next block: mempool is full');
  const included = indexedTx(TYPE_URL.createSession, new ProtoWriter().bytes(1, fromHex(SESSION_HEX)).uint64(2, 1n).uint64(3, 1n).finish());
  /** The first broadcasts fail with these errors, the next one is taken. */
  function setup(...failures: unknown[]) {
    const waits: number[] = [];
    let broadcasts = 0;
    const broadcaster: TxBroadcaster = {
      signAndBroadcastSync: async () => {
        broadcasts += 1;
        if (failures.length > 0) throw failures.shift();
        return 'TXHASH';
      },
      getTx: async () => included,
    };
    const startupRetry = { ...DEFAULT_STARTUP_RETRY, sleep: async (ms: number) => void waits.push(ms) };
    const w = new CosmjsChainWriter({ broadcaster, signerAddress: 'trueopen1me', fee, inclusion: instant, startupRetry });
    return { create: () => w.createSession({ initialBuilder: BUILDER, initialDeposit: '0' }), waits, broadcasts: () => broadcasts };
  }

  it('sends again, about one block later and then after twice as long', async () => {
    const t = setup(STARTING, STARTING);
    expect((await t.create()).sessionId).toBe(SESSION_ID);
    expect([t.broadcasts(), t.waits]).toEqual([3, [1500, 3000]]);
  });

  it('gives up after four broadcasts with a retriable error', async () => {
    const t = setup(STARTING, STARTING, STARTING, STARTING, STARTING);
    await expect(t.create()).rejects.toMatchObject({ code: 'CHAIN_TX_REJECTED', retriable: true, details: { codespace: 'sdk', code: 20 } });
    expect([t.broadcasts(), t.waits]).toEqual([4, [1500, 3000, 6000]]);
  });

  it('sends nothing twice after any other failure: wrong signature, full mempool, lost connection', async () => {
    for (const e of [new BroadcastTxError(4, 'sdk', 'signature verification failed: unauthorized'), new BroadcastTxError(20, 'sdk', 'mempool is full'), new Error('socket hang up')]) {
      const t = setup(e);
      await expect(t.create()).rejects.toThrow();
      expect([t.broadcasts(), t.waits]).toEqual([1, []]);
    }
  });
});

describe('CosmjsChainWriter', () => {
  // node MsgCreateSessionResponse: bytes session_id=1, uint64 session_nonce=2, status=3.
  it('createSession: session_id bytes are converted to 0x + 64 lowercase hex, owner is filled in from the tx signer', async () => {
    const respBytes = new ProtoWriter()
      .bytes(1, fromHex(SESSION_HEX)).uint64(2, 7n).uint64(3, 1n)
      .finish();
    const bc = new FakeBroadcaster(indexedTx(TYPE_URL.createSession, respBytes));
    const w = new CosmjsChainWriter({ broadcaster: bc, signerAddress: 'trueopen1me', fee, inclusion: instant });
    const r = await w.createSession({ initialBuilder: 'trueopen1yfse4c367uc2rja5g3905ynmnuv2hjk8gcgvfl', initialDeposit: '0' });
    expect(r).toEqual({
      sessionId: SESSION_ID, owner: 'trueopen1me', nonce: 7n, status: 'MUTATION_STATUS_V1_APPLIED',
    });
    expect(bc.last?.messages[0]?.typeUrl).toBe(TYPE_URL.createSession);
    expect((bc.last?.messages[0]?.value as { signer: string }).signer).toBe('trueopen1me');
  });

  // node MsgCancelOrderResponse: bytes task_id=1, cancelled_sequence=2, next_expected_sequence=3, status=4.
  it('cancelOrder: decodes task_id, and no longer sends the removed ownerSignature field', async () => {
    const respBytes = new ProtoWriter()
      .bytes(1, fromHex(TASK_HEX)).uint64(2, 3n).uint64(3, 4n).uint64(4, 1n)
      .finish();
    const bc = new FakeBroadcaster(indexedTx(TYPE_URL.cancelOrder, respBytes));
    const w = new CosmjsChainWriter({ broadcaster: bc, signerAddress: 'trueopen1me', fee, inclusion: instant });
    const r = await w.cancelOrder({ sessionId: SESSION_ID, orderSequence: 3n, ownerSignature: 'abcd01' });
    expect(r.taskId).toBe(TASK_ID);
    expect(r.nextExpectedSequence).toBe(4n);
    expect(bc.last?.messages[0]?.value).not.toHaveProperty('ownerSignature');
  });

  it('createSession with a session key puts the grant in the Msg value', async () => {
    const bc = new FakeBroadcaster(indexedTx(TYPE_URL.createSession, new ProtoWriter().bytes(1, fromHex(SESSION_HEX)).uint64(2, 1n).uint64(3, 1n).finish()));
    const w = new CosmjsChainWriter({ broadcaster: bc, signerAddress: 'trueopen1me', fee, inclusion: instant });
    const sessionKey = { sessionKey: new Uint8Array(20).fill(3), expiryHeight: 50n, spendCap: '0' };
    await w.createSession({ sessionKey, initialBuilder: BUILDER, initialDeposit: '0' });
    expect(bc.last?.messages[0]?.value).toEqual({ signer: 'trueopen1me', sessionKey, initialBuilder: BUILDER, initialDeposit: '0' });
  });

  // node MsgUpdateSessionKeyResponse: optional bytes key=1, expiry=2, Amount cap=3, Amount spent=4, set_height=5, status=6.
  it('updateSessionKey: broadcasts the right typeUrl and decodes the response', async () => {
    const amt = (v: string) => new ProtoWriter().string(1, v).finish();
    const key = new Uint8Array(20).fill(3);
    const respBytes = new ProtoWriter()
      .bytes(1, key).uint64(2, 50n).message(3, amt('100')).message(4, amt('0')).uint64(5, 10n).uint64(6, 1n)
      .finish();
    const bc = new FakeBroadcaster(indexedTx(TYPE_URL.updateSessionKey, respBytes));
    const w = new CosmjsChainWriter({ broadcaster: bc, signerAddress: 'trueopen1me', fee, inclusion: instant });
    const action = { set: { sessionKey: key, expiryHeight: 50n, spendCap: '100' } };
    const r = await w.updateSessionKey({ sessionId: SESSION_ID, action });
    expect(bc.last?.messages[0]?.typeUrl).toBe(TYPE_URL.updateSessionKey);
    expect(bc.last?.messages[0]?.value).toEqual({ signer: 'trueopen1me', sessionId: SESSION_ID, action });
    expect(r).toEqual({ sessionKey: key, expiryHeight: 50n, spendCap: '100', spent: '0', setHeight: 10n, status: 'MUTATION_STATUS_V1_APPLIED' });
  });

  it('throws when the tx was included but the state machine rejected it (code != 0)', async () => {
    const failed = indexedTx(TYPE_URL.createSession, new Uint8Array(), 5);
    const w = new CosmjsChainWriter({ broadcaster: new FakeBroadcaster(failed), signerAddress: 'trueopen1me', fee, inclusion: instant });
    await expect(w.createSession({ initialBuilder: 'trueopen1yfse4c367uc2rja5g3905ynmnuv2hjk8gcgvfl', initialDeposit: '0' })).rejects.toMatchObject({ code: 'CHAIN_TX_FAILED' });
  });

  // node x/task/types/errors.go registrations, wrapped as DeliverTx raw logs carry them.
  for (const [code, rawLog, sdkCode] of [
    [1144, 'failed to execute message; message index: 0: expiry is outside the current registration window: invalid session key', 'CHAIN_SESSION_KEY_INVALID'],
    [1144, 'failed to execute message; message index: 0: amount atomic_units exceeds uint64: invalid session key', 'CHAIN_SESSION_KEY_INVALID'],
    [1145, 'failed to execute message; message index: 0: session key expired', 'CHAIN_SESSION_KEY_EXPIRED'],
    [1146, 'failed to execute message; message index: 0: session key spend cap exceeded', 'CHAIN_SESSION_KEY_SPEND_CAP_EXCEEDED'],
    [1105, 'failed to execute message; message index: 0: session cannot update authorization: invalid session id', 'CHAIN_SESSION_CLOSED'],
    [4, 'failed to execute message; message index: 0: signer must be session owner: unauthorized', 'CHAIN_SESSION_NOT_OWNER'],
  ] as const) {
    it(`a session-key tx failing with code ${code} is ${sdkCode}`, async () => {
      const failed = indexedTx(TYPE_URL.updateSessionKey, new Uint8Array(), code, rawLog);
      const w = new CosmjsChainWriter({ broadcaster: new FakeBroadcaster(failed), signerAddress: 'trueopen1me', fee, inclusion: instant });
      await expect(w.updateSessionKey({ sessionId: SESSION_ID, action: { clear: true } })).rejects.toMatchObject({
        family: 'CHAIN_REJECT', code: sdkCode, retriable: false, details: { code, log: rawLog, txFailure: 'CHAIN_TX_FAILED' },
      });
    });
  }

  it('the code alone, or the text under another code, stays CHAIN_TX_FAILED', async () => {
    for (const [code, rawLog] of [[1144, 'something else'], [1105, 'failed: session not found: invalid session id'], [7, 'x: invalid session key']] as const) {
      const failed = indexedTx(TYPE_URL.createSession, new Uint8Array(), code, rawLog);
      const w = new CosmjsChainWriter({ broadcaster: new FakeBroadcaster(failed), signerAddress: 'trueopen1me', fee, inclusion: instant });
      await expect(w.createSession({ initialBuilder: BUILDER, initialDeposit: '0' })).rejects.toMatchObject({ code: 'CHAIN_TX_FAILED' });
    }
  });

  // ---- the point of splitting broadcast from wait ----
  //
  // signAndBroadcast does both behind one call, so a failure cannot say which half failed
  // and the whole thing cannot be retried: re-calling it re-queries the account sequence
  // and signs a NEW transaction, double-submitting if the first one landed after all. So
  // the broadcast happens once and only the lookup repeats.

  it('broadcasts exactly once no matter how long inclusion takes', async () => {
    const bc = new FakeBroadcaster(indexedTx(TYPE_URL.createSession, new ProtoWriter().bytes(1, fromHex(SESSION_HEX)).uint64(2, 7n).uint64(3, 1n).finish()), 5);
    const w = new CosmjsChainWriter({ broadcaster: bc, signerAddress: 'trueopen1me', fee, inclusion: instant });
    await w.createSession({ initialBuilder: 'trueopen1yfse4c367uc2rja5g3905ynmnuv2hjk8gcgvfl', initialDeposit: '0' });
    expect(bc.broadcasts).toBe(1);
    expect(bc.lookups).toBe(6); // five "not yet", then found
  });

  it('a failing lookup is retried and never re-broadcasts', async () => {
    // A dropped socket while asking whether the tx landed says nothing about the tx. The
    // old path would have surfaced this as a broadcast failure, inviting a resubmit.
    const bc = new FakeBroadcaster(
      indexedTx(TYPE_URL.createSession, new ProtoWriter().bytes(1, fromHex(SESSION_HEX)).uint64(2, 7n).uint64(3, 1n).finish()),
      0,
      3,
    );
    const w = new CosmjsChainWriter({ broadcaster: bc, signerAddress: 'trueopen1me', fee, inclusion: instant });
    const r = await w.createSession({ initialBuilder: 'trueopen1yfse4c367uc2rja5g3905ynmnuv2hjk8gcgvfl', initialDeposit: '0' });
    expect(r.sessionId).toBe(SESSION_ID);
    expect(bc.broadcasts).toBe(1);
    expect(bc.lookups).toBe(4); // three throws, then found
  });

  it('reports an unknown outcome rather than a failure when inclusion is never observed', async () => {
    // The tx may still land. Saying "failed" would invite a resubmit that double-submits,
    // so the error names the hash and is explicitly not retriable.
    const bc = new FakeBroadcaster(indexedTx(TYPE_URL.createSession, new Uint8Array()), 99);
    const w = new CosmjsChainWriter({
      broadcaster: bc, signerAddress: 'trueopen1me', fee,
      inclusion: { attempts: 3, intervalMs: 0, sleep: async () => {} },
    });
    await expect(w.createSession({ initialBuilder: 'trueopen1yfse4c367uc2rja5g3905ynmnuv2hjk8gcgvfl', initialDeposit: '0' })).rejects.toMatchObject({
      code: 'CHAIN_TX_INCLUSION_UNKNOWN',
      retriable: false,
    });
    await expect(w.createSession({ initialBuilder: 'trueopen1yfse4c367uc2rja5g3905ynmnuv2hjk8gcgvfl', initialDeposit: '0' })).rejects.toThrow(/TXHASH/);
    expect(bc.broadcasts).toBe(2); // one per call, never more
    expect(bc.lookups).toBe(6); // three per call
  });
});
