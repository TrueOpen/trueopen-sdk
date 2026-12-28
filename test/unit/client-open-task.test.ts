import { canonicalAccountAddressBytes } from '../../src/codec/address';
import { describe, it, expect } from 'vitest';
import { createRouterTransport, ConnectError, Code } from '@connectrpc/connect';
import type { Transport } from '@connectrpc/connect';
import { IngressAPI } from '../../src/gen/nexus/v1/ingress_pb.js';
import type { OpenTaskRequest } from '../../src/gen/nexus/v1/ingress_pb.js';
import { TrueOpenClient } from '../../src/client';
import type { ChainClient } from '../../src/transport/chain-client';
import type { TaskOrderIntent } from '../../src/order/task-order-input';
import { defaultGenerationParams } from '../../src/order/task-order-input';
import { TASK_TYPE, DEADLINE_LATENCY_CLASS } from '../../src/order/task-order';
import type { BuilderSetSnapshot, ServiceDescriptorRef, BeaconView, ParameterBucketView } from '../../src/types/hub';
import { deriveTaskId } from '../../src/order/order-signing';
import { dispatchRetryHeight } from '../../src/transport/dispatch-recovery';
import { TaskBuilderAllEndpointsFailedError } from '../../src/transport/fan-out-submit';
import {
    secp256k1PublicKey,
} from '../../src/signer/secp256k1';
import { ethSecp256k1Address } from '../../src/signer/eth-secp256k1';
import { privateKeyTypedDataSigner } from '../../src/signer/typed-data-signer';
import { fromHex, toHex } from '../../src/util/bytes';
import { hash32Text } from '../../src/codec/hash32';
import { fromBinary } from '@bufbuild/protobuf';
import { SignedOrderV2Schema } from '../../src/gen/task/v1/msg_assignment_pb.js';

const PRIV = fromHex('0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20');
const wallet = privateKeyTypedDataSigner(PRIV);
const pub = secp256k1PublicKey(PRIV);
const USER = ethSecp256k1Address(pub, 'trueopen');

const hexOf = (b: number): string => hash32Text(new Uint8Array(32).fill(b));
const amount = (atomicUnits: string) => ({ atomicUnits });
const SESSION = '0xb793a05ff8441795fca46a890b906b0c81af9d8d7a4d53e82de53a1c917b9883';
const SET_HASH = hexOf(0x15);
const ANCHOR = hexOf(0x14);
const PAYLOAD = new TextEncoder().encode('trueopen-input');

const ADDRS = [
  'trueopen1yfse4c367uc2rja5g3905ynmnuv2hjk8gcgvfl',
  'trueopen1870sqtdru7dj3xgwpzcexry0dwvyz2ku7xv9mg',
  'trueopen1wltmkp6cpvulh9ya7z0hhw0cpgwsvsdccd5man',
];

const snapshot: BuilderSetSnapshot = {
  builderSetId: 'genesis-1', builderSetVersion: 1n, effectiveHeight: 1n,
  builders: ADDRS.join(','), setHash: SET_HASH,
};

/** Satisfies both TaskBuilderReader and TaskOrderContextReader. */
const hub = {
  getLatestHeight: async (): Promise<bigint> => 1_000n,
  getBuilderSetAtHeight: async (): Promise<BuilderSetSnapshot> => snapshot,
  getBeacon: async (height: bigint): Promise<BeaconView> => ({
    height, blockHash: ANCHOR, randomnessHex: toHex(new Uint8Array(32).fill(0x01)), sourceTag: 'proposer_vrf_v1', verified: true,
  }),
  getTaskGenerationLimits: async () => ({
    maxOutputTokens: 131_072n, topKMax: 1000n, stopSequenceMaxItems: 16n,
    stopSequenceMaxBytesEach: 128n, stopSequenceMaxTotalBytes: 1024n, stopTokenMaxItems: 64n,
  }),
  getParameterBucket: async (kind: string): Promise<ParameterBucketView> => ({
    bucketKind: kind, bucketKey: 'default', version: 1n, currentVersion: 1n, effectiveHeight: 0n, timeoutEntries: [],
  }),
  getBusinessDenom: async (): Promise<string> => 'utrueopen',
  getProfile: async () => ({ pricing: { minOrderValue: 0n, verifyRatioBps: 0n, initialOutputPrice: 0n } }),
  getServiceDescriptor: async (id: string): Promise<ServiceDescriptorRef> => ({
    participantType: 'PARTICIPANT_TYPE_BUILDER', participantId: id, descriptorVersion: 2n,
    endpoints: [{ endpointKind: 'SERVICE_ENDPOINT_KIND_NEXUS_GRPC', uri: `grpc://${id}:8080`, protocolVersion: 'v1' }],
    descriptorHash: hexOf(0xaa), updatedHeight: 1n,
  }),
} as never;

const order: TaskOrderIntent = {
  modelId: '0xad410b3157d13dbfb8263e92914cfe5a75868ce68fd722d2f73c75ff8cc7378b',
  profileVersion: 1,
  taskType: TASK_TYPE.TEXT_GENERATION,
  payload: PAYLOAD,
  inputBucket: 1,
  outputBudgetBucket: 1,
  generationParams: defaultGenerationParams(128n, 2_000n),
  amounts: {
    priceBid: amount('100000'), maxFee: amount('1000'),
    assignmentPriorityFee: amount('0'), txFeeReserve: amount('0'),
  },
  earliestSubmitHeight: 1_000n,
  orderExpireHeight: 2_000n,
  latencyClass: DEADLINE_LATENCY_CLASS.STANDARD,
};

function fakeChain(): ChainClient {
  return {
    async querySession(id) {
      return { boundBuilder: ADDRS[0]!, sessionId: id, owner: USER, nextExpectedSequence: 0n, lastActiveHeight: 0n, openPendingCount: 0n, status: 'ACTIVE', sessionKeyExpiryHeight: 0n, sessionKeySpendCap: '0', sessionKeySpent: '0', sessionKeySetHeight: 0n };
    },
    async querySessionNonce() { return { nextSessionNonce: 0n }; },
    async createSession() { return { sessionId: SESSION, owner: USER, nonce: 0n, status: 'MUTATION_STATUS_V1_APPLIED' }; },
    async cancelOrder(i) { return { taskId: 'task-1', cancelledSequence: i.orderSequence, nextExpectedSequence: i.orderSequence + 1n, status: 'MUTATION_STATUS_V1_APPLIED' }; },
    async updateSessionKey() { throw new Error('unused'); },
  };
}

function acceptTransport(seen: { calls: number; frames: OpenTaskRequest[] }): Transport {
  return createRouterTransport(({ service }) => {
    service(IngressAPI, {
      async openTask(reqs: AsyncIterable<OpenTaskRequest>) {
        seen.calls += 1;
        for await (const f of reqs) seen.frames.push(f);
        return { taskId: '', accepted: true, reason: '', sessionId: SESSION };
      },
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
    } as any);
  });
}

function makeClient(seen: { calls: number; frames: OpenTaskRequest[] }, chain: ChainClient = fakeChain()): TrueOpenClient {
  return new TrueOpenClient({
    chainId: 'trueopen-localnet-1', userAddress: USER, wallet,
    chain, ingressTransport: acceptTransport({ calls: 0, frames: [] }),
    hub, ingressTransportFactory: () => acceptTransport(seen),
    nonce: () => new Uint8Array(32).fill(1),
    signatureChainId: 424242n,
    feeDenom: 'utrueopen',
  });
}

describe('TrueOpenClient.openTask', () => {
  it('assembles once and sends only to the bound Builder', async () => {
    const seen = { calls: 0, frames: [] as OpenTaskRequest[] };
    const res = await makeClient(seen).openTask({
      sessionId: SESSION, orderSequence: 3n, order, idempotencyKey: 'idem-1',
    });

    expect(res.accepted).toBe(true);
    expect(res.endpointsTried).toBe(1);
    expect(seen.calls).toBe(1); // only the bound Builder is contacted
    expect(res.taskId).toBe(deriveTaskId(SESSION, 3n));
    expect(res.taskHash).toMatch(/^0x[0-9a-f]{64}$/);

    // Context is fetched from the chain and returned, for reuse/debugging.
    expect(res.context.sessionAnchorBlockHash).toBeUndefined();
    expect(res.context.builderSetId).toBe('genesis-1');
    expect(res.context.timeoutBucketVersion).toBe(1n);
    // the order is anchored at the latest height (no anchor lag).
    expect(res.context.sessionAnchorHeight).toBe(1000n);
  });

  it('every OpenTask declares the input attestation fields; the only setting turns that off', async () => {
    const headers: Headers[] = [];
    const transport = createRouterTransport(({ service }) => {
      service(IngressAPI, {
        async openTask(reqs: AsyncIterable<OpenTaskRequest>, ctx: { requestHeader: Headers }) {
          headers.push(ctx.requestHeader);
          for await (const _ of reqs) void _;
          return { taskId: '', accepted: true, reason: '', sessionId: SESSION };
        },
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
      } as any);
    });
    const open = (over: { declareInputAttestation?: false }) => new TrueOpenClient({
      chainId: 'trueopen-localnet-1', userAddress: USER, wallet, chain: fakeChain(), ingressTransport: transport, hub,
      ingressTransportFactory: () => transport, nonce: () => new Uint8Array(32).fill(1), signatureChainId: 424242n, feeDenom: 'utrueopen', ...over,
    }).openTask({ sessionId: SESSION, orderSequence: 3n, order, idempotencyKey: 'idem-1' });
    await open({});
    await open({ declareInputAttestation: false });
    expect(headers.map((h) => h.get('Trueopen-Input-Attestation'))).toEqual(['1', null]);
  });

  it('sends no input token statement unless a counter is configured', async () => {
    const seen = { calls: 0, frames: [] as OpenTaskRequest[] };
    await makeClient(seen).openTask({ sessionId: SESSION, orderSequence: 3n, order, idempotencyKey: 'idem-1' });
    const header = seen.frames.find((f) => f.frame.case === 'header')!.frame.value as { inputTokensAttestation?: unknown };
    expect(header.inputTokensAttestation).toBeUndefined();
  });

  it('signs the configured counter\'s count beside the order, bound to its task hash', async () => {
    const seen = { calls: 0, frames: [] as OpenTaskRequest[] };
    const asked: { modelId: string; profileVersion: number; bytes: number }[] = [];
    const client = new TrueOpenClient({
      chainId: 'trueopen-localnet-1', userAddress: USER, wallet,
      chain: fakeChain(), ingressTransport: acceptTransport({ calls: 0, frames: [] }),
      hub, ingressTransportFactory: () => acceptTransport(seen),
      nonce: () => new Uint8Array(32).fill(1),
      signatureChainId: 424242n,
      feeDenom: 'utrueopen',
      inputTokenCounter: (r) => {
        asked.push({ modelId: r.modelId, profileVersion: r.profileVersion, bytes: r.payload.length });
        return 9;
      },
    });
    const res = await client.openTask({ sessionId: SESSION, orderSequence: 3n, order, idempotencyKey: 'idem-1' });
    expect(asked).toEqual([{ modelId: order.modelId, profileVersion: order.profileVersion, bytes: PAYLOAD.length }]);
    const header = seen.frames.find((f) => f.frame.case === 'header')!.frame.value as {
      inputTokensAttestation?: { inputTokenCount: bigint; orderDigest: Uint8Array; chainId: string; signatureChainId: bigint; userSignature: Uint8Array };
    };
    const att = header.inputTokensAttestation!;
    expect(att.inputTokenCount).toBe(9n);
    expect(hash32Text(att.orderDigest)).toBe(res.taskHash);
    expect(att.chainId).toBe('trueopen-localnet-1');
    expect(att.signatureChainId).toBe(424242n);
    expect(att.userSignature.length).toBe(65);
  });

  it('a newly effective BuilderSet is used for signing and routing', async () => {
    // A new set with a single member takes effect at 999, by the latest height (1000), which is the anchor.
    const rotated: BuilderSetSnapshot = {
      builderSetId: 'rotation-2', builderSetVersion: 2n, effectiveHeight: 999n, builders: ADDRS[0]!, setHash: hexOf(0x99),
    };
    const heights: bigint[] = [];
    const rotatingHub = {
      ...(hub as object),
      getBuilderSetAtHeight: async (h: bigint): Promise<BuilderSetSnapshot> => {
        heights.push(h);
        return h >= 999n ? rotated : snapshot;
      },
    } as never;
    const seen = { calls: 0, frames: [] as OpenTaskRequest[] };
    const contacted: string[] = [];
    const client = new TrueOpenClient({
      chainId: 'trueopen-localnet-1', userAddress: USER, wallet,
      signatureChainId: 424242n, feeDenom: 'utrueopen',
      chain: fakeChain(), ingressTransport: acceptTransport({ calls: 0, frames: [] }),
      hub: rotatingHub,
      ingressTransportFactory: (uri) => {
        contacted.push(uri);
        return acceptTransport(seen);
      },
      nonce: () => new Uint8Array(32).fill(1),
    });
    const res = await client.openTask({ sessionId: SESSION, orderSequence: 3n, order, idempotencyKey: 'idem-1' });

    // The BuilderSet is read once, at the anchor (latest) height, and that one read serves both
    // the signed context and the routing.
    expect(heights).toEqual([1000n]);
    expect(res.context.builderSetId).toBe('rotation-2');
    expect(res.context.builderSetHash).toBe(hexOf(0x99));
    // The Builders contacted are the anchor-height set's members, not the latest set's single member.
    expect(contacted.sort()).toEqual([ADDRS[0]].map((a) => `grpc://${a}:8080`));
  });

  it('expiry uses block height rather than a timestamp (nexus only accepts block height for OpenTask)', async () => {
    const seen = { calls: 0, frames: [] as OpenTaskRequest[] };
    await makeClient(seen).openTask({ sessionId: SESSION, orderSequence: 3n, order, idempotencyKey: 'idem-1' });
    const header = seen.frames.find((f) => f.frame.case === 'header')?.frame.value as { requestEnvelope?: { expiryHeightOrTime: bigint } };
    const expiry = header.requestEnvelope?.expiryHeightOrTime as bigint;
    // latestHeight(1000) + default 10-block window.
    expect(expiry).toBe(1_010n);
    // Constraint 1: must be a block height, not a unix millisecond timestamp (ingress/taskdata.go:221).
    expect(expiry).toBeLessThan(1_000_000_000_000n);
    // Constraint 2: must also fall within [height, height + RequestTTLBlocks]; nexus's default TTL is
    // 20 blocks (taskdata/authorizer.go:327). Using 300 gets rejected as NEXUS_DATA_EXPIRED - verified against a live chain.
    expect(expiry - 1_000n).toBeLessThanOrEqual(20n);
  });

  it('does not read the chain again when reusing an external context', async () => {
    const seen = { calls: 0, frames: [] as OpenTaskRequest[] };
    const first = await makeClient(seen).openTask({
      sessionId: SESSION, orderSequence: 3n, order, idempotencyKey: 'idem-1',
    });
    const again = await makeClient(seen).openTask({
      sessionId: SESSION, orderSequence: 4n, order, idempotencyKey: 'idem-2', context: first.context,
    });
    expect(again.context).toEqual(first.context);
    // Same order content but a different order_sequence must yield a different task_hash.
    expect(again.taskHash).not.toBe(first.taskHash);
  });

  it('one wallet signs the order and the request envelope, both as the order user', async () => {
    const seen = { calls: 0, frames: [] as OpenTaskRequest[] };
    await makeClient(seen).openTask({ sessionId: SESSION, orderSequence: 3n, order, idempotencyKey: 'idem-1' });
    const header = seen.frames.find((f) => f.frame.case === 'header')?.frame.value as {
      userAddress: string;
      requestEnvelope?: { signerAddress: string; signature: Uint8Array; signerPubkey: Uint8Array; requestDomain: string };
    };
    expect(header.requestEnvelope?.signerAddress).toBe(USER);
    expect(header.requestEnvelope?.requestDomain).toBe('TRUEOPEN_SDK_REQUEST_V2');
    expect(header.requestEnvelope?.signature).toHaveLength(65);
    expect(header.requestEnvelope?.signerPubkey).toHaveLength(0);
    expect(header.userAddress).toBe(USER);
  });

  it('the envelope chain_id is always the configured chain: a context for another chain is refused', async () => {
    const seen = { calls: 0, frames: [] as OpenTaskRequest[] };
    const client = makeClient(seen);
    const ok = await client.openTask({ sessionId: SESSION, orderSequence: 3n, order, idempotencyKey: 'idem-1' });
    const header = seen.frames.find((f) => f.frame.case === 'header')?.frame.value as { requestEnvelope?: { chainId: string } };
    expect(header.requestEnvelope?.chainId).toBe('trueopen-localnet-1');
    const calls = seen.calls;
    await expect(
      client.openTask({ sessionId: SESSION, orderSequence: 4n, order, idempotencyKey: 'idem-2', context: { ...ok.context, chainId: 'trueopen-other-1' } }),
    ).rejects.toMatchObject({ code: 'SDK_LOCAL_CHAIN_ID_MISMATCH' });
    expect(seen.calls).toBe(calls);
  });

  it('a wallet holding another account is refused before anything is sent', async () => {
    const seen = { calls: 0, frames: [] as OpenTaskRequest[] };
    const client = new TrueOpenClient({
      chainId: 'trueopen-localnet-1', userAddress: USER,
      wallet: privateKeyTypedDataSigner(fromHex('02030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2021')),
      signatureChainId: 424242n, feeDenom: 'utrueopen',
      chain: fakeChain(), ingressTransport: acceptTransport({ calls: 0, frames: [] }),
      hub, ingressTransportFactory: () => acceptTransport(seen),
    });
    await expect(client.openTask({ sessionId: SESSION, orderSequence: 3n, order, idempotencyKey: 'idem-1' })).rejects.toMatchObject({
      code: 'SDK_LOCAL_SIGNER_ADDRESS_MISMATCH',
    });
    expect(seen.calls).toBe(0);
  });

  it('signature_chain_id defaults to 1 when not configured', () => {
    const client = new TrueOpenClient({
      chainId: 'trueopen-localnet-1', userAddress: USER, wallet,
      chain: fakeChain(), ingressTransport: acceptTransport({ calls: 0, frames: [] }),
    });
    expect(client.signatureChainId()).toBe(1n);
  });

  describe('idempotency key', () => {
    const open = (client: TrueOpenClient, payload: Uint8Array, idempotencyKey = 'idem-1') =>
      client.openTask({ sessionId: SESSION, orderSequence: 3n, order: { ...order, payload }, idempotencyKey });

    it('a retry with the same payload bytes is sent again', async () => {
      const seen = { calls: 0, frames: [] as OpenTaskRequest[] };
      const client = makeClient(seen);
      await open(client, PAYLOAD);
      await open(client, Uint8Array.from(PAYLOAD));
      expect(seen.calls).toBe(2);
    });

    it('a different payload under a used key is refused locally, before anything is sent', async () => {
      const seen = { calls: 0, frames: [] as OpenTaskRequest[] };
      const client = makeClient(seen);
      await open(client, PAYLOAD);
      // The same request re-serialized: a different byte sequence, so a different input_hash.
      await expect(open(client, new TextEncoder().encode('trueopen-input '))).rejects.toMatchObject({
        code: 'SDK_LOCAL_IDEMPOTENCY_KEY_REUSED',
        category: 'conflict',
      });
      expect(seen.calls).toBe(1);
      // A new key is a new request.
      await open(client, new TextEncoder().encode('trueopen-input '), 'idem-2');
      expect(seen.calls).toBe(2);
    });

    it('a call that failed before sending leaves the key free', async () => {
      const seen = { calls: 0, frames: [] as OpenTaskRequest[] };
      let reachable = false;
      const client = new TrueOpenClient({
        chainId: 'trueopen-localnet-1', userAddress: USER, wallet, signatureChainId: 424242n, feeDenom: 'utrueopen',
        chain: fakeChain(), ingressTransport: acceptTransport({ calls: 0, frames: [] }),
        // Signed and checked, then no Builder resolves: nothing was sent.
        hub: { ...(hub as object), getServiceDescriptor: async (id: string) => {
          if (!reachable) throw new Error('descriptor unavailable');
          return (hub as { getServiceDescriptor: (id: string) => Promise<ServiceDescriptorRef> }).getServiceDescriptor(id);
        } } as never,
        ingressTransportFactory: () => acceptTransport(seen),
        nonce: () => new Uint8Array(32).fill(1),
      });
      await expect(open(client, PAYLOAD)).rejects.toMatchObject({ code: 'TASK_BUILDER_NO_REACHABLE_ENDPOINT' });
      reachable = true;
      await open(client, new TextEncoder().encode('trueopen-input '));
      expect(seen.calls).toBe(1);
    });

    it('the record is per client', async () => {
      const seen = { calls: 0, frames: [] as OpenTaskRequest[] };
      await open(makeClient(seen), PAYLOAD);
      await open(makeClient(seen), new TextEncoder().encode('other-input'));
      expect(seen.calls).toBe(2);
    });
  });

  it('throws when hub/transportFactory is not configured', async () => {
    const client = new TrueOpenClient({
      chainId: 'trueopen-localnet-1', userAddress: USER, wallet,
      signatureChainId: 424242n, feeDenom: 'utrueopen',
      chain: fakeChain(), ingressTransport: acceptTransport({ calls: 0, frames: [] }),
      nonce: () => new Uint8Array(32).fill(1),
    });
    await expect(
      client.openTask({ sessionId: SESSION, orderSequence: 3n, order, idempotencyKey: 'idem-1' }),
    ).rejects.toMatchObject({ code: 'SDK_LOCAL_ROUTING_UNCONFIGURED' });
  });

  it('returns only the contacted bound Builder; unrelated failures do not cause fan-out', async () => {
    const seen = { calls: 0, frames: [] as OpenTaskRequest[] };
    const rejecting = createRouterTransport(({ service }) => {
      service(IngressAPI, {
        async openTask(reqs: AsyncIterable<OpenTaskRequest>) {
          for await (const _f of reqs) { /* drain */ }
          throw new ConnectError('builder down', Code.Unavailable);
        },
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
      } as any);
    });
    const client = new TrueOpenClient({
      chainId: 'trueopen-localnet-1', userAddress: USER, wallet,
      signatureChainId: 424242n,
      chain: fakeChain(), ingressTransport: acceptTransport({ calls: 0, frames: [] }),
      hub,
      ingressTransportFactory: (uri) => (uri.includes(ADDRS[1]!) ? rejecting : acceptTransport(seen)),
      nonce: () => new Uint8Array(32).fill(1),
    });
    const res = await client.openTask({ sessionId: SESSION, orderSequence: 3n, order, idempotencyKey: 'idem-1' });

    expect(res.accepted).toBe(true);
    expect(res.sessionId).toBe(SESSION);
    expect(res.builders.map((b) => b.address).sort()).toEqual([ADDRS[0]]);
    // Ranks are 1-based, in selection order.
    expect(res.builders.map((b) => b.rank)).toEqual([1]);
    for (const b of res.builders) {
      expect(b.serviceEndpoint).toBe(`grpc://${b.address}:8080`);
      if (b.address === ADDRS[1]) {
        expect(b.ack).toBeUndefined();
        expect(String((b.error as Error).message)).toMatch(/builder down/);
      } else {
        expect(b.ack?.accepted).toBe(true);
        expect(b.error).toBeUndefined();
      }
    }
    expect(res.unresolvedBuilders).toEqual([]);
  });

  it('signs the chain business_denom when no override is configured', async () => {
    const seen = { calls: 0, frames: [] as OpenTaskRequest[] };
    const client = new TrueOpenClient({
      chainId: 'trueopen-localnet-1', userAddress: USER, wallet,
      signatureChainId: 424242n,
      chain: fakeChain(), ingressTransport: acceptTransport({ calls: 0, frames: [] }),
      hub: { ...(hub as object), getBusinessDenom: async () => 'uchain' } as never,
      ingressTransportFactory: () => acceptTransport(seen),
      nonce: () => new Uint8Array(32).fill(1),
    });
    const res = await client.openTask({ sessionId: SESSION, orderSequence: 3n, order, idempotencyKey: 'idem-1' });
    expect(res.feeDenom).toBe('uchain');
  });

  it('refuses locally when the feeDenom override disagrees with the chain business_denom', async () => {
    const seen = { calls: 0, frames: [] as OpenTaskRequest[] };
    const client = new TrueOpenClient({
      chainId: 'trueopen-localnet-1', userAddress: USER, wallet,
      signatureChainId: 424242n, feeDenom: 'uusdc',
      chain: fakeChain(), ingressTransport: acceptTransport({ calls: 0, frames: [] }),
      hub, ingressTransportFactory: () => acceptTransport(seen),
      nonce: () => new Uint8Array(32).fill(1),
    });
    await expect(
      client.openTask({ sessionId: SESSION, orderSequence: 3n, order, idempotencyKey: 'idem-1' }),
    ).rejects.toMatchObject({ code: 'SDK_LOCAL_FEE_DENOM_MISMATCH' });
    expect(seen.calls).toBe(0);
  });

  it('runs the profile pricing checks before signing (min order value and max fee)', async () => {
    const withPricing = (minOrderValue: bigint, verifyRatioBps: bigint): TrueOpenClient =>
      new TrueOpenClient({
        chainId: 'trueopen-localnet-1', userAddress: USER, wallet,
        signatureChainId: 424242n,
        chain: fakeChain(), ingressTransport: acceptTransport({ calls: 0, frames: [] }),
        hub: {
          ...(hub as object),
          getProfile: async () => ({ pricing: { minOrderValue, verifyRatioBps, initialOutputPrice: 0n } }),
        } as never,
        ingressTransportFactory: () => { throw new Error('must not send'); },
        nonce: () => new Uint8Array(32).fill(1),
      });
    // worker = floor(128 x 100000 / 1e6) = 12
    await expect(
      withPricing(13n, 0n).openTask({ sessionId: SESSION, orderSequence: 3n, order, idempotencyKey: 'idem-1' }),
    ).rejects.toMatchObject({ code: 'SDK_LOCAL_ORDER_VALUE_BELOW_PROFILE_MIN' });
    // No profile minimum, but order_value (12) + tx_fee_reserve (0) > max_fee (10).
    const cheap = { ...order, amounts: { ...order.amounts, maxFee: amount('10') } };
    await expect(
      withPricing(0n, 0n).openTask({ sessionId: SESSION, orderSequence: 3n, order: cheap, idempotencyKey: 'idem-1' }),
    ).rejects.toMatchObject({ code: 'SDK_LOCAL_MAX_FEE_TOO_LOW' });
  });

  it('refuses to sign without pricing, unless the caller passes it', async () => {
    const seen = { calls: 0, frames: [] as OpenTaskRequest[] };
    const { getProfile: _drop, ...noProfile } = hub as unknown as Record<string, unknown>;
    const client = new TrueOpenClient({
      chainId: 'trueopen-localnet-1', userAddress: USER, wallet,
      signatureChainId: 424242n,
      chain: fakeChain(), ingressTransport: acceptTransport({ calls: 0, frames: [] }),
      hub: noProfile as never, ingressTransportFactory: () => acceptTransport(seen),
      nonce: () => new Uint8Array(32).fill(1),
    });
    await expect(
      client.openTask({ sessionId: SESSION, orderSequence: 3n, order, idempotencyKey: 'idem-1' }),
    ).rejects.toMatchObject({ code: 'SDK_LOCAL_PRICING_UNAVAILABLE' });
    const res = await client.openTask({
      sessionId: SESSION, orderSequence: 3n, order, idempotencyKey: 'idem-1',
      pricing: { minOrderValue: 1n, verifyRatioBps: 0n, initialOutputPrice: 0n },
    });
    expect(res.accepted).toBe(true);
  });
});

/**
 * Node only exposes `globalThis.crypto` unflagged from v19, and this package declares
 * `engines: node >=18`. Reading it directly made openTask throw SDK_LOCAL_NO_CRYPTO on the
 * minimum supported runtime unless the caller passed `config.nonce` -- which is exactly how
 * the examples e2e failed on node 18 while passing on node 20.
 */
describe('request nonce without globalThis.crypto (node 18)', () => {
  it('still signs a request, using the platform secure RNG rather than only WebCrypto', async () => {
    const seen = { calls: 0, frames: [] as OpenTaskRequest[] };
    const client = new TrueOpenClient({
      chainId: 'trueopen-localnet-1', userAddress: USER, wallet,
      chain: fakeChain(), ingressTransport: acceptTransport({ calls: 0, frames: [] }),
      hub, ingressTransportFactory: () => acceptTransport(seen),
      signatureChainId: 424242n, feeDenom: 'utrueopen',
      // No `nonce`: the SDK has to find its own random source.
    });

    let res: Awaited<ReturnType<TrueOpenClient['openTask']>>;
    const saved = Object.getOwnPropertyDescriptor(globalThis, 'crypto');
    Object.defineProperty(globalThis, 'crypto', { value: undefined, configurable: true });
    try {
      res = await client.openTask({ sessionId: SESSION, orderSequence: 3n, order, idempotencyKey: 'idem-nonce' });
    } finally {
      if (saved !== undefined) Object.defineProperty(globalThis, 'crypto', saved);
      else delete (globalThis as { crypto?: unknown }).crypto;
    }

    // The regression is that this threw SDK_LOCAL_NO_CRYPTO before reaching the network.
    expect(res.accepted).toBe(true);
    expect(seen.calls).toBeGreaterThan(0);
  });
});

describe('openTask: routing and prewarm run while the order is being signed', () => {
  it('prewarms the bound Builder before the wallet finishes signing', async () => {
    const prewarmed: string[] = [];
    let allPrewarmed!: () => void;
    const prewarmDone = new Promise<void>((r) => { allPrewarmed = r; });
    // The wallet only answers once the bound Builder was prewarmed: openTask cannot
    // complete unless routing and prewarm ran during signing.
    const slowWallet = {
      signTypedData: async (data: Parameters<typeof wallet.signTypedData>[0]) => {
        await Promise.race([prewarmDone, new Promise((_r, rej) => setTimeout(() => rej(new Error('not prewarmed during signing')), 2_000))]);
        return wallet.signTypedData(data);
      },
    };
    const seen = { calls: 0, frames: [] as OpenTaskRequest[] };
    const client = new TrueOpenClient({
      chainId: 'trueopen-localnet-1', userAddress: USER, wallet: slowWallet,
      chain: fakeChain(), ingressTransport: acceptTransport({ calls: 0, frames: [] }),
      hub, ingressTransportFactory: () => acceptTransport(seen),
      ingressPrewarm: async (uri) => {
        prewarmed.push(uri);
        if (prewarmed.length === 1) allPrewarmed();
      },
      nonce: () => new Uint8Array(32).fill(1), signatureChainId: 424242n, feeDenom: 'utrueopen',
    });
    const res = await client.openTask({ sessionId: SESSION, orderSequence: 3n, order, idempotencyKey: 'idem-1' });
    expect(res.accepted).toBe(true);
    // Phase 1 dispatches to the bound Builder only, so only it is prewarmed.
    expect(prewarmed).toEqual([`grpc://${ADDRS[0]}:8080`]);
  });

  it('a failing prewarm never fails the order', async () => {
    const seen = { calls: 0, frames: [] as OpenTaskRequest[] };
    const client = new TrueOpenClient({
      chainId: 'trueopen-localnet-1', userAddress: USER, wallet,
      chain: fakeChain(), ingressTransport: acceptTransport({ calls: 0, frames: [] }),
      hub, ingressTransportFactory: () => acceptTransport(seen),
      ingressPrewarm: async () => { throw new Error('unreachable'); },
      nonce: () => new Uint8Array(32).fill(1), signatureChainId: 424242n, feeDenom: 'utrueopen',
    });
    const res = await client.openTask({ sessionId: SESSION, orderSequence: 3n, order, idempotencyKey: 'idem-1' });
    expect(res.accepted).toBe(true);
    expect(seen.calls).toBe(1);
  });

  it('resolveTaskBuilders gives the same Builders openTask then uses, before anything is signed', async () => {
    const contacted: string[] = [];
    const client = new TrueOpenClient({
      chainId: 'trueopen-localnet-1', userAddress: USER, wallet,
      chain: fakeChain(), ingressTransport: acceptTransport({ calls: 0, frames: [] }),
      hub, ingressTransportFactory: (uri) => { contacted.push(uri); return acceptTransport({ calls: 0, frames: [] }); },
      nonce: () => new Uint8Array(32).fill(1), signatureChainId: 424242n, feeDenom: 'utrueopen',
    });
    const pre = await client.resolveTaskBuilders({ sessionId: SESSION, orderSequence: 3n });
    expect(pre.taskId).toBe(deriveTaskId(SESSION, 3n));
    expect(contacted).toEqual([]);
    await client.openTask({ sessionId: SESSION, orderSequence: 3n, order, idempotencyKey: 'idem-1', context: pre.context });
    expect(contacted.sort()).toEqual(pre.endpoints.map((e) => e.serviceEndpoint).sort());
  });
});

it('an acknowledgement timeout aborts the original RPC and recovery contacts the next Builder', async () => {
  let aborted = false;
  const destinations: string[] = [];
  const slow = createRouterTransport(({ service }) => service(IngressAPI, {
    async openTask(_requests, context) {
      return await new Promise<never>((_resolve, reject) => {
        context.signal.addEventListener('abort', () => { aborted = true; reject(context.signal.reason); }, { once: true });
      });
    },
  }));
  const seen = { calls: 0, frames: [] as OpenTaskRequest[] };
  const client = new TrueOpenClient({
    chainId: 'trueopen-localnet-1', userAddress: USER, wallet, chain: fakeChain(), hub,
    signatureChainId: 424242n, feeDenom: 'utrueopen', ingressTransport: slow,
    ingressTransportFactory: uri => { destinations.push(uri); return destinations.length === 1 ? slow : acceptTransport(seen); },
  });
  const result = await client.openTaskWithRecovery({ sessionId: SESSION, order, idempotencyKey: 'timeout', ackTimeoutMs: 20 }, { maxAttempts: 2, maxPolls: 1, pollIntervalMs: 0 });
  expect(result.accepted).toBe(true);
  expect(aborted).toBe(true);
  expect(destinations).toEqual([ADDRS[0], ADDRS[1]].map(a => `grpc://${a}:8080`));
});

it('resolves a recorded-task error detail through QueryTask without sending the order again', async () => {
  const { OpenTaskResponseSchema } = await import('../../src/gen/nexus/v1/ingress_pb.js');
  const taskId = deriveTaskId(SESSION, 0n);
  const contacted: string[] = [];
  let queried = 0;
  const transport = createRouterTransport(({ service }) => service(IngressAPI, {
    async openTask() {
      throw new ConnectError('NEXUS_INGRESS_SESSION_BOUND_ELSEWHERE', Code.FailedPrecondition, undefined, [{ desc: OpenTaskResponseSchema, value: { taskId, boundBuilder: ADDRS[1], status: 4 } }]);
    },
  }));
  const client = new TrueOpenClient({
    chainId: 'trueopen-localnet-1', userAddress: USER, wallet, chain: fakeChain(), hub,
    signatureChainId: 424242n, feeDenom: 'utrueopen', ingressTransport: transport,
    ingressTransportFactory: uri => { contacted.push(uri); return transport; },
    taskReader: { queryTask: async id => { queried++; expect(id).toBe(taskId); return { view: 'active', taskId, acceptedTaskHash: hexOf(1), winnerWorker: USER, modelId: hexOf(2), profileVersion: 1n, orderSequence: 0n }; }, queryInferReceipt: async () => undefined },
  });
  await expect(client.openTask({ sessionId: SESSION, order, idempotencyKey: 'recorded' })).rejects.toMatchObject({ code: 'NEXUS_INGRESS_SESSION_BOUND_ELSEWHERE', details: { taskId, boundBuilder: ADDRS[1] } });
  contacted.length = 0;
  expect(await client.openTaskWithRecovery({ sessionId: SESSION, order, idempotencyKey: 'recorded' }, { maxAttempts: 3, maxPolls: 2, pollIntervalMs: 0 })).toMatchObject({ status: 4, taskId, boundBuilder: ADDRS[1] });
  expect(contacted).toEqual([`grpc://${ADDRS[0]}:8080`]);
  expect(queried).toBe(1);
});

it('surfaces the retry height of a NO_CAPACITY refusing an exhausted retry as a typed detail', async () => {
  const { OpenTaskResponseSchema } = await import('../../src/gen/nexus/v1/ingress_pb.js');
  const transport = createRouterTransport(({ service }) => service(IngressAPI, {
    async openTask() {
      throw new ConnectError('NEXUS_INGRESS_NO_CAPACITY: epoch 11: no member of the order is left after rank 4 of 4; dispatchable_height=1200',
        Code.FailedPrecondition, undefined, [{ desc: OpenTaskResponseSchema, value: { dispatchAvailableHeight: 1200n } }]);
    },
  }));
  const client = new TrueOpenClient({
    chainId: 'trueopen-localnet-1', userAddress: USER, wallet, chain: fakeChain(), hub,
    signatureChainId: 424242n, feeDenom: 'utrueopen', ingressTransport: transport, ingressTransportFactory: () => transport,
  });
  const error = await client.openTask({ sessionId: SESSION, order, idempotencyKey: 'exhausted' }).catch((e: unknown) => e);
  expect(error).toMatchObject({ code: 'TASK_BUILDER_ALL_ENDPOINTS_FAILED' });
  expect((error as TaskBuilderAllEndpointsFailedError<{ serviceEndpoint: string }, { accepted: boolean }>).results[0]?.error)
    .toMatchObject({ code: 'NEXUS_INGRESS_NO_CAPACITY', category: 'capacity', details: { dispatchAvailableHeight: 1200n } });
  expect(dispatchRetryHeight(error)).toBe(1200n);
});

describe('a retry before the refusing Builder\'s retry height (issue #38)', () => {
  async function setup(refuseFirst: boolean) {
    const { OpenTaskResponseSchema } = await import('../../src/gen/nexus/v1/ingress_pb.js');
    const state = { sends: 0, height: 1_000n };
    const transport = createRouterTransport(({ service }) => service(IngressAPI, {
      async openTask(req: AsyncIterable<OpenTaskRequest>) {
        for await (const _ of req) { void _; }
        state.sends += 1;
        if (refuseFirst && state.sends === 1) {
          throw new ConnectError('NEXUS_INGRESS_NO_CAPACITY: epoch 11: no member of the order is left after rank 4 of 4; dispatchable_height=1200',
            Code.FailedPrecondition, undefined, [{ desc: OpenTaskResponseSchema, value: { dispatchAvailableHeight: 1200n } }]);
        }
        return { taskId: deriveTaskId(SESSION, 0n), accepted: true, reason: '', sessionId: SESSION, status: 1 };
      },
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    } as any));
    const client = new TrueOpenClient({
      chainId: 'trueopen-localnet-1', userAddress: USER, wallet, chain: fakeChain(),
      hub: Object.assign({}, hub, { getLatestHeight: async (): Promise<bigint> => state.height }),
      signatureChainId: 424242n, feeDenom: 'utrueopen', ingressTransport: transport, ingressTransportFactory: () => transport,
    });
    return { client, state };
  }

  it('refuses the same sequence locally before the height, under a new key or the same one, and sends from it', async () => {
    const { client, state } = await setup(true);
    await expect(client.openTask({ sessionId: SESSION, order, idempotencyKey: 'a' })).rejects.toMatchObject({ code: 'TASK_BUILDER_ALL_ENDPOINTS_FAILED' });
    expect(state.sends).toBe(1);
    // A new key (a re-signed order) and the recorded key (an exact resend) are both refused locally.
    for (const key of ['b', 'a']) {
      await expect(client.openTask({ sessionId: SESSION, order, idempotencyKey: key })).rejects.toMatchObject({
        code: 'SDK_LOCAL_DISPATCH_RETRY_TOO_EARLY', retriable: true, details: { dispatchAvailableHeight: 1200n, latestHeight: 1_000n, orderSequence: 0n },
      });
    }
    expect(state.sends).toBe(1);
    // From the retry height the sequence is sent again.
    state.height = 1_200n;
    await expect(client.openTask({ sessionId: SESSION, order, idempotencyKey: 'c' })).resolves.toMatchObject({ accepted: true });
    expect(state.sends).toBe(2);
  });

  it('does not affect another sequence or an order that was never refused', async () => {
    const { client, state } = await setup(false);
    await expect(client.openTask({ sessionId: SESSION, order, idempotencyKey: 'x' })).resolves.toMatchObject({ accepted: true });
    await expect(client.openTask({ sessionId: SESSION, order, idempotencyKey: 'y' })).resolves.toMatchObject({ accepted: true });
    expect(state.sends).toBe(2);
  });
});

describe('request envelope expiry', () => {
  it('counts from the current head even when a stale context is passed in (recovery moving Builders)', async () => {
    const seen = { calls: 0, frames: [] as OpenTaskRequest[] };
    const client = makeClient(seen);
    const first = await client.openTask({ sessionId: SESSION, orderSequence: 3n, order, idempotencyKey: 'idem-1' });
    const stale = { ...first.context, latestHeight: first.context.latestHeight - 400n };
    seen.frames.length = 0;
    await client.openTask({ sessionId: SESSION, orderSequence: 3n, order, idempotencyKey: 'idem-2', context: stale });
    const header = seen.frames.find((f) => f.frame.case === 'header')?.frame.value as { requestEnvelope?: { expiryHeightOrTime: bigint } };
    // hub latest is 1000; the default request TTL is 10 blocks.
    expect(header.requestEnvelope?.expiryHeightOrTime).toBe(1_010n);
  });
});

describe('order lifetime (wire #49 max_order_lifetime_blocks)', () => {
  const signedOrder = (frames: OpenTaskRequest[]) => {
    const header = frames.find((f) => f.frame.case === 'header')?.frame.value as { orderEnvelope: Uint8Array };
    return fromBinary(SignedOrderV2Schema, header.orderEnvelope).order!;
  };
  const sessionWith = (frozenParams?: { maxOrderLifetimeBlocks: bigint; recordDeadlineBlocks: bigint }): ChainClient => ({
    ...fakeChain(),
    async querySession(id) {
      return { ...(await fakeChain().querySession(id)), ...(frozenParams ? { frozenParams } : {}) };
    },
  });

  it('anchors the order at the latest height and keeps the requested lifetime', async () => {
    const seen = { calls: 0, frames: [] as OpenTaskRequest[] };
    const res = await makeClient(seen).openTask({
      sessionId: SESSION, orderSequence: 3n, idempotencyKey: 'idem-1',
      order: { ...order, earliestSubmitHeight: 1n, orderExpireHeight: 601n }, // a 600-block lifetime
    });
    const signed = signedOrder(seen.frames);
    expect(signed.earliestSubmitHeight).toBe(res.context.latestHeight);
    expect(signed.orderExpireHeight).toBe(res.context.latestHeight + 600n);
  });

  it('refuses, before anything is sent, a lifetime above the Session\'s frozen maximum', async () => {
    const seen = { calls: 0, frames: [] as OpenTaskRequest[] };
    const client = makeClient(seen, sessionWith({ maxOrderLifetimeBlocks: 120n, recordDeadlineBlocks: 60n }));
    await expect(client.openTask({
      sessionId: SESSION, orderSequence: 3n, idempotencyKey: 'idem-1',
      order: { ...order, earliestSubmitHeight: 1_000n, orderExpireHeight: 1_121n },
    })).rejects.toMatchObject({ code: 'SDK_LOCAL_ORDER_LIFETIME_INVALID' });
    expect(seen.calls).toBe(0);
    await client.openTask({
      sessionId: SESSION, orderSequence: 3n, idempotencyKey: 'idem-2',
      order: { ...order, earliestSubmitHeight: 1_000n, orderExpireHeight: 1_120n },
    });
    expect(seen.calls).toBe(1);
  });

  it('without frozen params uses the protocol ceiling of 7200 blocks, never the current params', async () => {
    const seen = { calls: 0, frames: [] as OpenTaskRequest[] };
    const client = makeClient(seen);
    await expect(client.openTask({
      sessionId: SESSION, orderSequence: 3n, idempotencyKey: 'idem-1',
      order: { ...order, earliestSubmitHeight: 1_000n, orderExpireHeight: 8_201n },
    })).rejects.toMatchObject({ code: 'SDK_LOCAL_ORDER_LIFETIME_INVALID' });
    await expect(client.openTask({
      sessionId: SESSION, orderSequence: 3n, idempotencyKey: 'idem-2',
      order: { ...order, earliestSubmitHeight: 1_000n, orderExpireHeight: 1_000n },
    })).rejects.toMatchObject({ code: 'SDK_LOCAL_ORDER_LIFETIME_INVALID' });
    expect(seen.calls).toBe(0);
  });
});
