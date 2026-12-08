import { describe, it, expect } from 'vitest';
import type { EncodeObject } from '@cosmjs/proto-signing';
import type { IndexedTx, StdFee } from '@cosmjs/stargate';
import { create, toBinary } from '@bufbuild/protobuf';
import { CosmjsChainWriter, composeChainClient } from '../../src/transport/cosmjs-chain-writer';
import type { TxBroadcaster } from '../../src/transport/cosmjs-chain-writer';
import type { ChainReader } from '../../src/transport/chain-client';
import { TYPE_URL } from '../../src/transport/task-msgs';
import { ProtoWriter } from '../../src/codec/protobuf';
import { fromHex } from '../../src/util/bytes';
import { TrueOpenClient } from '../../src/client';
import { generateIsolatedOwnerKey } from '../../src/session/isolated-session';
import { MsgCreateIsolatedSessionResponseSchema } from '../../src/gen/task/v1/msg_session_pb';
import { MutationStatusV1 } from '../../src/gen/shared/v1/common_pb.js';

const SESSION_HEX = '33530796a5c450a2c5264ec40d1eeabf0e581d3f84dc09b45c35ac8259f4706a';
const SIGNER = 'trueopen1jah6xx0ve056wgl3cxlxhe393ywwwyuamfl037';
const fee: StdFee = { amount: [{ denom: 'uusdc', amount: '1' }], gas: '200000' };

function indexedTx(typeUrl: string, value: Uint8Array, code = 0, rawLog = ''): IndexedTx {
  return { code, height: 1, txIndex: 0, hash: 'TXHASH', events: [], rawLog, tx: new Uint8Array(), gasUsed: 1n, gasWanted: 1n, msgResponses: [{ typeUrl, value }] } as unknown as IndexedTx;
}

/** A broadcaster whose lookups answer null `pendingLookups` times, then `resp` (or throw when `resp` is an Error). */
class Lookups implements TxBroadcaster {
  broadcasts = 0;
  lookups = 0;
  constructor(private readonly resp: IndexedTx | Error, private readonly pendingLookups = 0) {}
  async signAndBroadcastSync(_s: string, _m: readonly EncodeObject[]): Promise<string> { this.broadcasts += 1; return 'TXHASH'; }
  async getTx(): Promise<IndexedTx | null> {
    this.lookups += 1;
    if (this.lookups <= this.pendingLookups) return null;
    if (this.resp instanceof Error) throw this.resp;
    return this.resp;
  }
}

const reader = { querySession: async () => { throw new Error('unused'); }, querySessionNonce: async () => ({ nextSessionNonce: 0n }) } as unknown as ChainReader;
const sessionResp = new ProtoWriter().bytes(1, fromHex(SESSION_HEX)).uint64(2, 7n).uint64(3, 1n).finish();

describe('settling a broadcast of unknown outcome by tx hash', () => {
  it('CHAIN_TX_INCLUSION_UNKNOWN names the hash in details, and resumeCreateSession settles it without a second broadcast', async () => {
    const bc = new Lookups(indexedTx(TYPE_URL.createSession, sessionResp), 3);
    const w = new CosmjsChainWriter({ broadcaster: bc, signerAddress: SIGNER, fee, inclusion: { attempts: 2, intervalMs: 0, sleep: async () => {} } });
    const e = await w.createSession({ initialBuilder: 'trueopen1yfse4c367uc2rja5g3905ynmnuv2hjk8gcgvfl', initialDeposit: '0' }).catch((x: unknown) => x);
    expect(e).toMatchObject({ code: 'CHAIN_TX_INCLUSION_UNKNOWN', details: { txHash: 'TXHASH' } });
    // Still in the mempool: nothing to adopt yet.
    expect(await w.resumeCreateSession('TXHASH')).toBeUndefined();
    // Included: the same result createSession would have returned.
    expect(await w.resumeCreateSession('TXHASH')).toEqual({ sessionId: `0x${SESSION_HEX}`, owner: SIGNER, nonce: 7n, status: 'MUTATION_STATUS_V1_APPLIED' });
    expect(bc.broadcasts).toBe(1);
  });

  it('a transaction that landed and was rejected is CHAIN_TX_FAILED; a failed lookup is retriable', async () => {
    const failed = new CosmjsChainWriter({ broadcaster: new Lookups(indexedTx(TYPE_URL.createSession, new Uint8Array(), 5, 'insufficient funds')), signerAddress: SIGNER, fee });
    await expect(failed.resumeCreateSession('TXHASH')).rejects.toMatchObject({ code: 'CHAIN_TX_FAILED', details: { txHash: 'TXHASH', code: 5 } });
    const down = new CosmjsChainWriter({ broadcaster: new Lookups(new Error('socket hang up')), signerAddress: SIGNER, fee });
    await expect(down.resumeCreateSession('TXHASH')).rejects.toMatchObject({ code: 'CHAIN_QUERY_UNAVAILABLE', retriable: true });
  });

  it('TrueOpenClient.resumeCreateSession returns the session handle, labelled', async () => {
    const w = new CosmjsChainWriter({ broadcaster: new Lookups(indexedTx(TYPE_URL.createSession, sessionResp), 1), signerAddress: SIGNER, fee });
    const client = new TrueOpenClient({
      chainId: 'trueopen-localnet-1', userAddress: SIGNER, wallet: { signTypedData: async () => new Uint8Array(65) },
      chain: composeChainClient(reader, w), ingressTransport: {} as never,
    });
    expect(await client.resumeCreateSession('TXHASH')).toBeUndefined();
    expect(await client.resumeCreateSession('TXHASH', 'recovered')).toMatchObject({ sessionId: `0x${SESSION_HEX}`, owner: SIGNER, label: 'recovered', nextExpectedSequence: 0n });
    // An adapter without lookups says so.
    const { resumeCreateSession: _omitted, ...withoutLookups } = composeChainClient(reader, w);
    const bare = new TrueOpenClient({
      chainId: 'trueopen-localnet-1', userAddress: SIGNER, wallet: { signTypedData: async () => new Uint8Array(65) },
      chain: withoutLookups, ingressTransport: {} as never,
    });
    await expect(bare.resumeCreateSession('TXHASH')).rejects.toMatchObject({ code: 'SDK_LOCAL_TX_RESUME_UNSUPPORTED' });
  });

  it('TrueOpenClient.resumeCreateIsolatedSession checks the owner against the key and reads the reserve', async () => {
    const ownerKey = generateIsolatedOwnerKey();
    const resp = (owner: string) => toBinary(MsgCreateIsolatedSessionResponseSchema, create(MsgCreateIsolatedSessionResponseSchema, {
      sessionId: new Uint8Array(32).fill(0x55), ownerAddress: owner, sessionNonce: 1n, status: MutationStatusV1.APPLIED,
    }));
    const clientFor = (owner: string, withHub: boolean) => new TrueOpenClient({
      chainId: 'trueopen-localnet-1', userAddress: SIGNER, wallet: { signTypedData: async () => new Uint8Array(65) },
      chain: composeChainClient(reader, new CosmjsChainWriter({ broadcaster: new Lookups(indexedTx(TYPE_URL.createIsolatedSession, resp(owner))), signerAddress: SIGNER, fee })),
      ingressTransport: {} as never,
      ...(withHub ? { hub: { getIsolatedSessionParams: async () => ({ enabled: true, funderTypes: ['ACCOUNT'], adminReserve: '50000', sessionMinPrefund: '0' }) } as never } : {}),
    });
    const h = await clientFor(ownerKey.address, true).resumeCreateIsolatedSession('TXHASH', ownerKey, 'again');
    expect(h).toMatchObject({ sessionId: `0x${'55'.repeat(32)}`, owner: ownerKey.address, adminReserve: '50000', label: 'again', funder: { kind: 'ACCOUNT', accountAddress: SIGNER }, refundTarget: { kind: 'ACCOUNT', accountAddress: SIGNER } });
    expect(h?.ownerKey).toBe(ownerKey);
    expect((await clientFor(ownerKey.address, false).resumeCreateIsolatedSession('TXHASH', ownerKey))?.adminReserve).toBeUndefined();
    await expect(clientFor(SIGNER, true).resumeCreateIsolatedSession('TXHASH', ownerKey)).rejects.toMatchObject({ code: 'CHAIN_ISOLATED_SESSION_OWNER_MISMATCH' });
  });
});
