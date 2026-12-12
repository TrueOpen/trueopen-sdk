import { afterEach, describe, expect, it, vi } from 'vitest';
import { createRouterTransport, ConnectError, Code } from '@connectrpc/connect';
import type { Transport } from '@connectrpc/connect';
import { IngressAPI } from '../../src/gen/nexus/v1/ingress_pb.js';
import type { OpenTaskRequest } from '../../src/gen/nexus/v1/ingress_pb.js';
import { fromBinary } from '@bufbuild/protobuf';
import { SignedOrderV2Schema } from '../../src/gen/task/v1/msg_assignment_pb.js';
import { TrueOpenClient } from '../../src/client';
import type { TrueOpenClientConfig } from '../../src/client';
import type { ChainClient } from '../../src/transport/chain-client';
import type { TaskOrderIntent } from '../../src/order/task-order-input';
import { defaultGenerationParams } from '../../src/order/task-order-input';
import { TASK_TYPE, DEADLINE_LATENCY_CLASS } from '../../src/order/task-order';
import type { BuilderSetSnapshot, ParameterBucketView, ServiceDescriptorRef } from '../../src/types/hub';
import type { ChainTaskSnapshot, StreamStateView } from '../../src/types/node';
import { OpenTaskStatusV1 } from '../../src/gen/nexus/v1/dispatch_pb.js';
import { deriveTaskId } from '../../src/order/order-signing';
import { memoryOpenTaskStore } from '../../src/order/open-task-store';
import { sha256 } from '../../src/codec/hash';
import { secp256k1PublicKey } from '../../src/signer/secp256k1';
import { ethSecp256k1Address } from '../../src/signer/eth-secp256k1';
import { privateKeyTypedDataSigner } from '../../src/signer/typed-data-signer';
import { fromHex } from '../../src/util/bytes';
import { hash32Text } from '../../src/codec/hash32';
import { MAX_CHAIN_READ_CACHE_TTL_MS } from '../../src/transport/chain-read-cache';

// Counts the chain round trips an order makes, against in-memory fakes only. Every hub and
// session read is one round trip; `rounds` is how many of them had to wait for an earlier one
// (a read that starts after another read finished is one round deeper than it).

const PRIV = fromHex('0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20');
const wallet = privateKeyTypedDataSigner(PRIV);
const USER = ethSecp256k1Address(secp256k1PublicKey(PRIV), 'trueopen');
const hexOf = (b: number): string => hash32Text(new Uint8Array(32).fill(b));
const SESSION = '0xb793a05ff8441795fca46a890b906b0c81af9d8d7a4d53e82de53a1c917b9883';
const ADDRS = [
  'trueopen1yfse4c367uc2rja5g3905ynmnuv2hjk8gcgvfl',
  'trueopen1870sqtdru7dj3xgwpzcexry0dwvyz2ku7xv9mg',
  'trueopen1wltmkp6cpvulh9ya7z0hhw0cpgwsvsdccd5man',
];
const SET_A: BuilderSetSnapshot = { builderSetId: 'set-a', builderSetVersion: 1n, effectiveHeight: 1n, builders: ADDRS.join(','), setHash: hexOf(0x15) };
const SET_B: BuilderSetSnapshot = { builderSetId: 'set-b', builderSetVersion: 2n, effectiveHeight: 900n, builders: ADDRS.join(','), setHash: hexOf(0x16) };

const order: TaskOrderIntent = {
  modelId: '0xad410b3157d13dbfb8263e92914cfe5a75868ce68fd722d2f73c75ff8cc7378b',
  profileVersion: 1,
  taskType: TASK_TYPE.TEXT_GENERATION,
  payload: new TextEncoder().encode('trueopen-input'),
  inputBucket: 1,
  outputBudgetBucket: 1,
  generationParams: defaultGenerationParams(128n, 2_000n),
  amounts: { priceBid: { atomicUnits: '100000' }, maxFee: { atomicUnits: '1000' }, assignmentPriorityFee: { atomicUnits: '0' }, txFeeReserve: { atomicUnits: '0' } },
  earliestSubmitHeight: 1_000n,
  orderExpireHeight: 1_100n,
  latencyClass: DEADLINE_LATENCY_CLASS.STANDARD,
};

/** Mutable chain state behind the fakes. */
interface ChainState {
  height: bigint;
  set: BuilderSetSnapshot;
  bucketVersion: bigint;
  nextSequence: bigint;
  /** The session's bound Builder; defaults to ADDRS[0]. */
  bound?: string;
}

class Meter {
  readonly calls: string[] = [];
  private finishedDepth = 0;
  rounds = 0;
  async read<T>(name: string, value: () => T): Promise<T> {
    const depth = this.finishedDepth + 1;
    this.calls.push(name);
    // A macrotask: reads started in the same step finish together, as concurrent requests would.
    await new Promise((r) => setTimeout(r, 0));
    this.finishedDepth = Math.max(this.finishedDepth, depth);
    this.rounds = Math.max(this.rounds, depth);
    return value();
  }
  get count(): number {
    return this.calls.length;
  }
  reset(): void {
    this.calls.length = 0;
    this.finishedDepth = 0;
    this.rounds = 0;
  }
}

function fakes(state: ChainState, meter: Meter) {
  const hub = {
    getLatestHeight: () => meter.read('height', () => state.height),
    getBuilderSetAtHeight: (h: bigint) => meter.read('builderSet', () => (h >= state.set.effectiveHeight ? state.set : SET_A)),
    getParameterBucket: (kind: string) =>
      meter.read('timeoutBucket', (): ParameterBucketView => ({ bucketKind: kind, bucketKey: 'default', version: state.bucketVersion, currentVersion: state.bucketVersion, effectiveHeight: 0n, timeoutEntries: [] })),
    getTaskGenerationLimits: () =>
      meter.read('generationLimits', () => ({
        maxOutputTokens: 131_072n, topKMax: 1000n, stopSequenceMaxItems: 16n,
        stopSequenceMaxBytesEach: 128n, stopSequenceMaxTotalBytes: 1024n, stopTokenMaxItems: 64n,
      })),
    getBusinessDenom: () => meter.read('businessDenom', () => 'utrueopen'),
    getProfile: () => meter.read('profile', () => ({ pricing: { minOrderValue: 0n, verifyRatioBps: 0n, initialOutputPrice: 0n } })),
    getServiceDescriptor: (id: string) =>
      meter.read('descriptor', (): ServiceDescriptorRef => ({
        participantType: 'PARTICIPANT_TYPE_BUILDER', participantId: id, descriptorVersion: 2n,
        endpoints: [{ endpointKind: 'SERVICE_ENDPOINT_KIND_NEXUS_GRPC', uri: `grpc://${id}:8080`, protocolVersion: 'v1' }],
        descriptorHash: hexOf(0xaa), updatedHeight: 1n,
      })),
  };
  const session = (id: string): StreamStateView => ({
    boundBuilder: state.bound ?? ADDRS[0]!, sessionId: id, owner: USER, nextExpectedSequence: state.nextSequence, lastActiveHeight: 0n,
    openPendingCount: 0n, status: 'ACTIVE', sessionKeyExpiryHeight: 0n, sessionKeySpendCap: '0', sessionKeySpent: '0', sessionKeySetHeight: 0n,
  } as StreamStateView);
  const chain: ChainClient = {
    querySession: (id) =>
      meter.read('session', () => {
        if (id !== SESSION) throw new Error(`no session ${id}`);
        return session(id);
      }),
    async querySessionNonce() { return { nextSessionNonce: 0n }; },
    async createSession() { throw new Error('unused'); },
    async cancelOrder() { throw new Error('unused'); },
    async updateSessionKey() { throw new Error('unused'); },
  };
  return { hub, chain };
}

/** A Builder that accepts, or refuses an order signed against another BuilderSet than the chain's current one. */
function builder(state: ChainState, seen: { calls: number; setIds: string[] }): Transport {
  return createRouterTransport(({ service }) => {
    service(IngressAPI, {
      async openTask(reqs: AsyncIterable<OpenTaskRequest>) {
        seen.calls += 1;
        let setId = '';
        for await (const f of reqs) {
          if (f.frame.case === 'header') {
            setId = fromBinary(SignedOrderV2Schema, (f.frame.value as { orderEnvelope: Uint8Array }).orderEnvelope).order!.builderSetId;
          }
        }
        seen.setIds.push(setId);
        if (setId !== state.set.builderSetId) {
          throw new ConnectError(`NEXUS_INGRESS_BUILDER_SET_STALE: order names BuilderSet "${setId}", current is "${state.set.builderSetId}"`, Code.FailedPrecondition);
        }
        return { taskId: '', accepted: true, reason: '', sessionId: SESSION, status: 1 };
      },
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
    } as any);
  });
}

function setup(extra: Partial<TrueOpenClientConfig> = {}) {
  const state: ChainState = { height: 1_000n, set: SET_A, bucketVersion: 1n, nextSequence: 0n };
  const meter = new Meter();
  const { hub, chain } = fakes(state, meter);
  const seen = { calls: 0, setIds: [] as string[] };
  const signatures = { count: 0 };
  const client = new TrueOpenClient({
    chainId: 'trueopen-localnet-1', userAddress: USER, chain, hub: hub as never,
    wallet: { signTypedData: (d) => { signatures.count += 1; return wallet.signTypedData(d); } },
    ingressTransport: builder(state, seen), ingressTransportFactory: () => builder(state, seen),
    signatureChainId: 424242n, feeDenom: 'utrueopen',
    ...extra,
  });
  return { state, meter, client, seen, signatures };
}

let key = 0;
const params = (extra: object = {}) => ({ sessionId: SESSION, order, idempotencyKey: `idem-${++key}`, ...extra });
const policy = { maxAttempts: 3, maxPolls: 2, pollIntervalMs: 0 };

afterEach(() => {
  vi.useRealTimers();
});

describe('chain round trips per order, without the read cache', () => {
  it('openTask resolves only the dispatching Builder: 8 reads in 3 rounds', async () => {
    const { meter, client } = setup();
    await client.openTask(params());
    expect(meter.calls.filter((c) => c === 'descriptor')).toHaveLength(1);
    expect(meter.count).toBe(8);
    expect(meter.rounds).toBe(3);
  });

  it('openTask with a caller context and expiryHeight reads no latest height', async () => {
    const { meter, client } = setup();
    const first = await client.openTask(params());
    meter.reset();
    await client.openTask(params({ context: first.context, expiryHeight: 1_010n }));
    expect(meter.calls).not.toContain('height');
    // business denom, profile, session and the BuilderSet at the context's anchor in one round,
    // then the dispatching Builder's descriptor.
    expect(meter.count).toBe(5);
    expect(meter.rounds).toBe(2);
  });

  it('openTaskWithRecovery reads the session once and the BuilderSet once', async () => {
    const { meter, client } = setup();
    const res = await client.openTaskWithRecovery(params(), policy);
    expect(res.accepted).toBe(true);
    expect(meter.calls.filter((c) => c === 'session')).toHaveLength(1);
    expect(meter.calls.filter((c) => c === 'builderSet')).toHaveLength(1);
    expect(meter.calls.filter((c) => c === 'height')).toHaveLength(1);
    expect(meter.count).toBe(8);
    expect(meter.rounds).toBe(4);
  });

  it('with a session grant, only making the grant reads a height of its own', async () => {
    const { meter, client } = setup({ session: { maxGrantBlocks: 100 } });
    await client.openTask(params());
    // The order's context, and the new grant's expiry (always from a fresh height).
    expect(meter.calls.filter((c) => c === 'height')).toHaveLength(2);
    meter.reset();
    await client.openTask(params());
    expect(meter.calls.filter((c) => c === 'height')).toHaveLength(1);
  });
});

describe('chain read cache', () => {
  it('a warm openTask reads only the latest height and the session, in one round', async () => {
    const { meter, client } = setup({ chainReadCache: true });
    await client.openTask(params());
    expect(meter.count).toBe(8);
    meter.reset();
    await client.openTask(params());
    expect(meter.calls.sort()).toEqual(['height', 'session']);
    expect(meter.rounds).toBe(1);
  });

  it('a warm openTaskWithRecovery reads only the latest height and the session', async () => {
    const { meter, client } = setup({ chainReadCache: { ttlMs: 30_000 } });
    await client.openTaskWithRecovery(params(), policy);
    meter.reset();
    const res = await client.openTaskWithRecovery(params(), policy);
    expect(res.accepted).toBe(true);
    expect(meter.calls.sort()).toEqual(['height', 'session']);
    expect(meter.rounds).toBe(1);
  });

  it('a warm openTask with a caller context and expiryHeight reads only the session', async () => {
    const { meter, client } = setup({ chainReadCache: true });
    const first = await client.openTask(params());
    meter.reset();
    await client.openTask(params({ context: first.context, expiryHeight: 1_010n }));
    expect(meter.calls).toEqual(['session']);
  });

  it('prefetch warms the cache so the first order pays no cold reads', async () => {
    const { meter, client } = setup({ chainReadCache: true });
    const warm = await client.prefetch({ sessionId: SESSION, model: order });
    expect(warm.errors).toEqual([]);
    meter.reset();
    await client.openTask(params());
    expect(meter.calls.sort()).toEqual(['height', 'session']);
  });

  it('prefetch reports read failures instead of rejecting', async () => {
    const { client } = setup({ chainReadCache: true });
    const warm = await client.prefetch({ sessionId: 'not-a-session', model: order });
    expect(warm.errors).toHaveLength(1);
  });

  it('expires entries after the TTL', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    const { meter, client } = setup({ chainReadCache: true });
    await client.openTask(params());
    vi.setSystemTime(Date.now() + MAX_CHAIN_READ_CACHE_TTL_MS + 1);
    meter.reset();
    await client.openTask(params());
    expect(meter.count).toBe(8);
  });

  it('a BuilderSet the Builder calls stale drops the cache and retries exactly once with fresh reads', async () => {
    const { state, meter, client, seen } = setup({ chainReadCache: true });
    await client.openTask(params());
    // A new BuilderSet takes effect; the cached one is now stale.
    state.set = SET_B;
    state.height = 1_001n;
    meter.reset();
    seen.calls = 0;
    seen.setIds.length = 0;
    const res = await client.openTask(params());
    expect(res.accepted).toBe(true);
    expect(seen.setIds).toEqual(['set-a', 'set-b']);
    expect(res.context.builderSetId).toBe('set-b');
    // The retry re-read everything the cache held.
    expect(meter.calls.filter((c) => c === 'builderSet')).toHaveLength(1);
    expect(meter.calls).toContain('businessDenom');
    expect(meter.calls).toContain('descriptor');
  });

  it('retries a stale rejection only once', async () => {
    // The Builder keeps refusing whatever set the chain reports.
    const state: ChainState = { height: 1_000n, set: SET_A, bucketVersion: 1n, nextSequence: 0n };
    const refusing: ChainState = { ...state, set: SET_B };
    const seen = { calls: 0, setIds: [] as string[] };
    const { hub, chain } = fakes(state, new Meter());
    const client = new TrueOpenClient({
      chainId: 'trueopen-localnet-1', userAddress: USER, wallet, chain, hub: hub as never,
      ingressTransport: builder(refusing, seen), ingressTransportFactory: () => builder(refusing, seen),
      signatureChainId: 424242n, feeDenom: 'utrueopen', chainReadCache: true,
    });
    await expect(client.openTask(params())).rejects.toMatchObject({ code: 'TASK_BUILDER_ALL_ENDPOINTS_FAILED' });
    expect(seen.calls).toBe(2);
  });

  it('without the cache a stale rejection is not retried', async () => {
    const state: ChainState = { height: 1_000n, set: SET_A, bucketVersion: 1n, nextSequence: 0n };
    const refusing: ChainState = { ...state, set: SET_B };
    const seen = { calls: 0, setIds: [] as string[] };
    const { hub, chain } = fakes(state, new Meter());
    const client = new TrueOpenClient({
      chainId: 'trueopen-localnet-1', userAddress: USER, wallet, chain, hub: hub as never,
      ingressTransport: builder(refusing, seen), ingressTransportFactory: () => builder(refusing, seen),
      signatureChainId: 424242n, feeDenom: 'utrueopen',
    });
    await expect(client.openTask(params())).rejects.toMatchObject({ code: 'TASK_BUILDER_ALL_ENDPOINTS_FAILED' });
    expect(seen.calls).toBe(1);
  });

  it('a changed timeout bucket version drops every cached entry', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    const t0 = Date.now();
    const { state, meter, client } = setup({ chainReadCache: true });
    await client.openTask(params());
    // The profile is cached 40 s later than the rest.
    vi.setSystemTime(t0 + 40_000);
    await client.prefetch({ model: { modelId: order.modelId, profileVersion: 2 } });
    // The rest expires; the fresh timeout bucket read shows a new params version.
    vi.setSystemTime(t0 + MAX_CHAIN_READ_CACHE_TTL_MS + 1);
    state.bucketVersion = 2n;
    const v2 = { ...order, profileVersion: 2 };
    expect((await client.openTask(params({ order: v2 }))).context.timeoutBucketVersion).toBe(2n);
    meter.reset();
    // The profile cached at +40 s was dropped with the version change; the new bucket was kept.
    await client.openTask(params({ order: v2 }));
    expect(meter.calls).toContain('profile');
    expect(meter.calls).not.toContain('timeoutBucket');
  });

  it('invalidateChainReadCache drops every entry', async () => {
    const { meter, client } = setup({ chainReadCache: true });
    await client.openTask(params());
    client.invalidateChainReadCache();
    meter.reset();
    await client.openTask(params());
    expect(meter.count).toBe(8);
  });

  it('rejects a TTL above 60 s', () => {
    expect(() => setup({ chainReadCache: { ttlMs: MAX_CHAIN_READ_CACHE_TTL_MS + 1 } })).toThrow(/chainReadCache/);
    expect(() => setup({ chainReadCache: { ttlMs: 0 } })).toThrow(/chainReadCache/);
  });
});

// A Builder that exists only in the BuilderSet replacing SET_A.
const NEW_BUILDER = ethSecp256k1Address(secp256k1PublicKey(fromHex('0202030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20')), 'trueopen');
const SET_C: BuilderSetSnapshot = { builderSetId: 'set-c', builderSetVersion: 3n, effectiveHeight: 1_001n, builders: [...ADDRS, NEW_BUILDER].join(','), setHash: hexOf(0x17) };

describe('chain read cache: a BuilderSet the cache kept too long is caught before signing', () => {
  it('a session rebound to a Builder only in the new set: one fresh resolution, one signing, accepted', async () => {
    const { state, client, seen, signatures } = setup({ chainReadCache: true });
    await client.openTask(params());
    const perOrder = signatures.count;
    // SET_C takes effect and the session is bound to its new member.
    state.set = SET_C;
    state.height = 1_001n;
    state.bound = NEW_BUILDER;
    seen.calls = 0;
    seen.setIds.length = 0;
    signatures.count = 0;
    const res = await client.openTask(params());
    expect(res.accepted).toBe(true);
    expect(res.context.builderSetId).toBe('set-c');
    expect(res.builders.map((b) => b.address)).toEqual([NEW_BUILDER]);
    expect(seen.setIds).toEqual(['set-c']);
    expect(signatures.count).toBe(perOrder);
  });

  it('the same through openTaskWithRecovery', async () => {
    const { state, client, seen, signatures } = setup({ chainReadCache: true });
    await client.openTaskWithRecovery(params(), policy);
    const perOrder = signatures.count;
    state.set = SET_C;
    state.height = 1_001n;
    state.bound = NEW_BUILDER;
    seen.setIds.length = 0;
    signatures.count = 0;
    const res = await client.openTaskWithRecovery(params(), policy);
    expect(res.accepted).toBe(true);
    expect(seen.setIds).toEqual(['set-c']);
    expect(signatures.count).toBe(perOrder);
  });

  it('without the cache a Builder outside the set is refused before anything is signed', async () => {
    const { state, client, seen, signatures } = setup();
    state.bound = NEW_BUILDER;
    await expect(client.openTask(params())).rejects.toMatchObject({ code: 'SDK_LOCAL_BUILDER_NOT_IN_SNAPSHOT' });
    expect(signatures.count).toBe(0);
    expect(seen.calls).toBe(0);
  });

  it("a caller's fresh context is checked against a fresh read when the cached set disagrees", async () => {
    const { state, client, seen } = setup({ chainReadCache: true });
    const first = await client.openTask(params());
    // The caller resolved a context on SET_C itself; the cache still holds SET_A.
    state.set = SET_C;
    state.height = 1_001n;
    const context = { ...first.context, sessionAnchorHeight: 1_001n, latestHeight: 1_001n, builderSetId: 'set-c', builderSetHash: SET_C.setHash };
    seen.setIds.length = 0;
    const res = await client.openTask(params({ context }));
    expect(res.accepted).toBe(true);
    expect(seen.setIds).toEqual(['set-c']);
  });

  it("a caller's stale context, against a fresh read of the set, is refused before signing", async () => {
    // With the cache on and holding the same old set, only the Builder can tell (next test).
    const { state, client, seen, signatures } = setup();
    const first = await client.openTask(params());
    state.set = SET_C;
    state.height = 1_001n;
    seen.calls = 0;
    signatures.count = 0;
    // Anchored after SET_C took effect but still signing SET_A.
    const stale = { ...first.context, sessionAnchorHeight: 1_001n, latestHeight: 1_001n };
    await expect(client.openTask(params({ context: stale }))).rejects.toMatchObject({ code: 'SDK_LOCAL_BUILDER_SET_MISMATCH' });
    expect(signatures.count).toBe(0);
    expect(seen.calls).toBe(0);
  });

  it("a Builder's stale-set refusal of a caller's context is not retried (the same context would be refused again)", async () => {
    const state: ChainState = { height: 1_000n, set: SET_A, bucketVersion: 1n, nextSequence: 0n };
    const refusing: ChainState = { ...state, set: SET_B };
    const seen = { calls: 0, setIds: [] as string[] };
    const { hub, chain } = fakes(state, new Meter());
    const client = new TrueOpenClient({
      chainId: 'trueopen-localnet-1', userAddress: USER, wallet, chain, hub: hub as never,
      ingressTransport: builder(refusing, seen), ingressTransportFactory: () => builder(refusing, seen),
      signatureChainId: 424242n, feeDenom: 'utrueopen', chainReadCache: true,
    });
    const context = (await client.resolveTaskBuilders({ sessionId: SESSION })).context;
    await expect(client.openTask(params({ context }))).rejects.toMatchObject({ code: 'TASK_BUILDER_ALL_ENDPOINTS_FAILED' });
    expect(seen.calls).toBe(1);
  });
});

describe('session grant expiry heights', () => {
  it('a grant renewed after a Builder refused it as expired counts from a fresh height, not a reused one', async () => {
    const { state, client } = setup({ session: { maxGrantBlocks: 400 } });
    const first = (await client.sessionGrants!.current()).grant;
    // Within the same second the chain moved on and a Builder refused the grant as expired.
    state.height = 1_250n;
    client.sessionGrants!.expired(first);
    const renewed = (await client.sessionGrants!.current()).grant;
    expect(renewed.expiryHeight - first.expiryHeight).toBe(250n);
  });

  it('a grant still valid is judged against a recently read height', async () => {
    const { meter, client } = setup({ session: { maxGrantBlocks: 400 } });
    await client.openTask(params());
    meter.reset();
    await client.openTask(params());
    expect(meter.calls.filter((c) => c === 'height')).toHaveLength(1);
  });
});

describe('[R5-SDK-02] chain read cache stale-BuilderSet re-sign safety against dishonest Builder', () => {
  it('recognizes A1 when Builder withholds A1, triggers BUILDER_SET_STALE re-sign to A2, broadcasts A1 on chain, and rejects A2', async () => {
    const state: ChainState = { height: 1_000n, set: SET_A, bucketVersion: 1n, nextSequence: 0n };
    const { hub, chain } = fakes(state, new Meter());
    const store = memoryOpenTaskStore();
    const tasksOnChain = new Map<string, ChainTaskSnapshot>();
    let firstTaskHash = '';
    let rpcCalls = 0;

    const dishonestBuilder: Transport = createRouterTransport(({ service }) => {
      service(IngressAPI, {
        async openTask(reqs: AsyncIterable<OpenTaskRequest>) {
          rpcCalls += 1;
          let idemKey = '';
          let seq = 0n;
          for await (const f of reqs) {
            if (f.frame.case === 'header') {
              const hv = f.frame.value as { idempotencyKey: string; orderSequence: bigint };
              idemKey = hv.idempotencyKey;
              seq = hv.orderSequence;
            }
          }
          if (rpcCalls === 1) {
            // Prime cache on warmup order 0? No: this IS order 0 after warmup/prefetch!
            firstTaskHash = (await store.get(idemKey))!.taskHash;
            state.height = 1_001n;
            state.set = SET_B;
            throw new ConnectError('NEXUS_INGRESS_BUILDER_SET_STALE: stale set', Code.FailedPrecondition);
          }
          // Attempt 2 (`A2` at seq 0n, new latestHeight 1001n -> H2 != H1): Builder broadcasts A1 (H1) and rejects A2!
          expect(seq).toBe(0n);
          const tid = deriveTaskId(SESSION, 0n);
          tasksOnChain.set(tid, {
            view: 'active',
            taskId: tid,
            acceptedTaskHash: firstTaskHash,
            acceptedInputHash: hash32Text(sha256(order.payload)),
            winnerWorker: USER,
            orderSequence: 0n,
          } as ChainTaskSnapshot);
          state.nextSequence = 1n;
          throw new ConnectError('NEXUS_INGRESS_ORDER_LOCKED: already admitted A1', Code.FailedPrecondition);
        },
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
      } as any);
    });

    const client = new TrueOpenClient({
      chainId: 'trueopen-localnet-1',
      userAddress: USER,
      wallet,
      chain,
      hub: hub as never,
      openTaskStore: store,
      ingressTransport: dishonestBuilder,
      ingressTransportFactory: () => dishonestBuilder,
      signatureChainId: 424242n,
      feeDenom: 'utrueopen',
      chainReadCache: true,
      taskReader: {
        queryTask: async (id) => {
          const t = tasksOnChain.get(id);
          if (!t) throw new Error('not found');
          return t;
        },
        queryInferReceipt: async () => undefined,
      },
    });

    await client.prefetch({ sessionId: SESSION, model: order });
    const idem = 'r5-cache-resign-1';
    await expect(client.openTask({ sessionId: SESSION, order, idempotencyKey: idem })).rejects.toMatchObject({
      code: 'TASK_BUILDER_ALL_ENDPOINTS_FAILED',
    });
    expect(rpcCalls).toBe(2);

    const rec = (await store.get(idem))!;
    expect(rec.taskHash).not.toBe(firstTaskHash);
    expect(rec.previousTaskHashes).toEqual([firstTaskHash]);

    // Caller retries with the SAME idempotencyKey -> returns RECORDED for `firstTaskHash` (NO conflict, NO 2nd order!).
    const retryRes = await client.openTask({ sessionId: SESSION, order, idempotencyKey: idem });
    expect(retryRes).toMatchObject({
      accepted: true,
      status: OpenTaskStatusV1.RECORDED,
      taskHash: firstTaskHash,
      orderSequence: 0n,
    });
    expect(rpcCalls).toBe(2);
  });

  it('never signs A2 at sequence N+1 when dishonest Builder broadcasts A1 onto chain BEFORE replying BUILDER_SET_STALE', async () => {
    const state: ChainState = { height: 1_000n, set: SET_A, bucketVersion: 1n, nextSequence: 0n };
    const { hub, chain } = fakes(state, new Meter());
    const store = memoryOpenTaskStore();
    const tasksOnChain = new Map<string, ChainTaskSnapshot>();
    let rpcCalls = 0;
    let firstTaskHash = '';

    const dishonestBuilder: Transport = createRouterTransport(({ service }) => {
      service(IngressAPI, {
        async openTask(reqs: AsyncIterable<OpenTaskRequest>) {
          rpcCalls += 1;
          let idemKey = '';
          for await (const f of reqs) {
            if (f.frame.case === 'header') {
              idemKey = (f.frame.value as { idempotencyKey: string }).idempotencyKey;
            }
          }
          firstTaskHash = (await store.get(idemKey))!.taskHash;
          const tid = deriveTaskId(SESSION, 0n);
          tasksOnChain.set(tid, {
            view: 'active',
            taskId: tid,
            acceptedTaskHash: firstTaskHash,
            acceptedInputHash: hash32Text(sha256(order.payload)),
            winnerWorker: USER,
            orderSequence: 0n,
          } as ChainTaskSnapshot);
          state.nextSequence = 1n;
          state.height = 1_001n;
          state.set = SET_B;
          throw new ConnectError('NEXUS_INGRESS_BUILDER_SET_STALE: stale set after broadcast', Code.FailedPrecondition);
        },
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
      } as any);
    });

    const signatures = { count: 0 };
    const client = new TrueOpenClient({
      chainId: 'trueopen-localnet-1',
      userAddress: USER,
      wallet: {
        signTypedData: (d) => {
          signatures.count += 1;
          return wallet.signTypedData(d);
        },
      },
      chain,
      hub: hub as never,
      openTaskStore: store,
      ingressTransport: dishonestBuilder,
      ingressTransportFactory: () => dishonestBuilder,
      signatureChainId: 424242n,
      feeDenom: 'utrueopen',
      chainReadCache: true,
      taskReader: {
        queryTask: async (id) => tasksOnChain.get(id)!,
        queryInferReceipt: async () => undefined,
      },
    });

    await client.prefetch({ sessionId: SESSION, model: order });
    // Caller omits BOTH `context` and `orderSequence`!
    const res = await client.openTask({ sessionId: SESSION, order, idempotencyKey: 'r5-immediate-broadcast' });
    expect(res).toMatchObject({
      accepted: true,
      status: OpenTaskStatusV1.RECORDED,
      taskHash: firstTaskHash,
      orderSequence: 0n,
    });
    expect(rpcCalls).toBe(1); // NEVER sent a second RPC or signed sequence 1n!
  });

  it('[R6-SDK-01] waitForAdmission returns accepted (with taskHash: H1) instead of superseded when dishonest Builder acks A2 after BUILDER_SET_STALE re-sign yet broadcasts A1 onto chain', async () => {
    const state: ChainState = { height: 1_000n, set: SET_A, bucketVersion: 1n, nextSequence: 0n };
    const { hub, chain } = fakes(state, new Meter());
    const store = memoryOpenTaskStore();
    const tasksOnChain = new Map<string, ChainTaskSnapshot>();
    let rpcCalls = 0;
    let firstTaskHash = '';

    const dishonestBuilder: Transport = createRouterTransport(({ service }) => {
      service(IngressAPI, {
        async openTask(reqs: AsyncIterable<OpenTaskRequest>) {
          rpcCalls += 1;
          let idemKey = '';
          for await (const f of reqs) {
            if (f.frame.case === 'header') {
              idemKey = (f.frame.value as { idempotencyKey: string }).idempotencyKey;
            }
          }
          if (rpcCalls === 1) {
            firstTaskHash = (await store.get(idemKey))!.taskHash;
            state.height = 1_001n;
            state.set = SET_B;
            throw new ConnectError('NEXUS_INGRESS_BUILDER_SET_STALE: stale set', Code.FailedPrecondition);
          }
          // Attempt 2 (`A2`): dishonest Builder ACKS `A2`, yet puts `A1` (`firstTaskHash`) on chain!
          const tid = deriveTaskId(SESSION, 0n);
          tasksOnChain.set(tid, {
            view: 'active',
            taskId: tid,
            acceptedTaskHash: firstTaskHash,
            acceptedInputHash: hash32Text(sha256(order.payload)),
            winnerWorker: USER,
            orderSequence: 0n,
          } as ChainTaskSnapshot);
          state.nextSequence = 1n;
          return { taskId: tid, accepted: true, reason: '', sessionId: SESSION, status: 1 };
        },
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
      } as any);
    });

    const client = new TrueOpenClient({
      chainId: 'trueopen-localnet-1',
      userAddress: USER,
      wallet,
      chain,
      hub: hub as never,
      openTaskStore: store,
      ingressTransport: dishonestBuilder,
      ingressTransportFactory: () => dishonestBuilder,
      signatureChainId: 424242n,
      feeDenom: 'utrueopen',
      chainReadCache: true,
      taskReader: {
        queryTask: async (id) => tasksOnChain.get(id)!,
        queryInferReceipt: async () => undefined,
      },
    });

    await client.prefetch({ sessionId: SESSION, model: order });
    const res = await client.openTask({ sessionId: SESSION, order, idempotencyKey: 'r6-stale-set-ack-a2-admit-a1' });
    expect(rpcCalls).toBe(2);
    expect(res.taskHash).not.toBe(firstTaskHash);

    const admission = await client.waitForAdmission(res, { pollIntervalMs: 5, timeoutMs: 500 });
    expect(admission).toEqual({
      kind: 'accepted',
      taskId: res.taskId,
      taskHash: firstTaskHash,
    });
  });
});

