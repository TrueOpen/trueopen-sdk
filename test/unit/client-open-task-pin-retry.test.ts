import { describe, it, expect } from 'vitest';
import { createRouterTransport, ConnectError, Code } from '@connectrpc/connect';
import type { Transport } from '@connectrpc/connect';
import { IngressAPI } from '../../src/gen/nexus/v1/ingress_pb.js';
import type { OpenTaskRequest } from '../../src/gen/nexus/v1/ingress_pb.js';
import { TrueOpenClient } from '../../src/client';
import { TrueOpenError } from '../../src/errors/errors';
import type { ChainClient } from '../../src/transport/chain-client';
import type { TaskOrderIntent } from '../../src/order/task-order-input';
import { defaultGenerationParams } from '../../src/order/task-order-input';
import { TASK_TYPE, DEADLINE_LATENCY_CLASS } from '../../src/order/task-order';
import type { BuilderSetSnapshot, ServiceDescriptorRef, BeaconView, ParameterBucketView } from '../../src/types/hub';
import { privKeySecp256k1DigestSigner, secp256k1PublicKey } from '../../src/signer/secp256k1';
import { ethSecp256k1Address } from '../../src/signer/eth-secp256k1';
import { privateKeyTypedDataSigner } from '../../src/signer/typed-data-signer';
import { fromHex, toHex } from '../../src/util/bytes';
import { hash32Text } from '../../src/codec/hash32';

// After a Builder rotates its certificate, the new fingerprint goes on-chain, but the
// descriptor the client is holding may still be the old fingerprint. If the handshake check
// mismatches, re-read that Builder's descriptor, and if the fingerprint changed, retry once with
// the new fingerprint - only once.

const PRIV = fromHex('0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20');
const wallet = privateKeyTypedDataSigner(PRIV);
const pub = secp256k1PublicKey(PRIV);
const USER = ethSecp256k1Address(pub, 'trueopen');
const hexOf = (b: number): string => hash32Text(new Uint8Array(32).fill(b));
const amount = (atomicUnits: string) => ({ atomicUnits });
const SESSION = '0xb793a05ff8441795fca46a890b906b0c81af9d8d7a4d53e82de53a1c917b9883';
const ADDRS = [
  'trueopen1yfse4c367uc2rja5g3905ynmnuv2hjk8gcgvfl',
  'trueopen1870sqtdru7dj3xgwpzcexry0dwvyz2ku7xv9mg',
  'trueopen1wltmkp6cpvulh9ya7z0hhw0cpgwsvsdccd5man',
];
const STALE = `0x${'aa'.repeat(32)}`;
const FRESH = `0x${'bb'.repeat(32)}`;

const snapshot: BuilderSetSnapshot = {
  builderSetId: 'genesis-1', builderSetVersion: 1n, effectiveHeight: 1n, builders: ADDRS.join(','), setHash: hexOf(0x15), };

const order: TaskOrderIntent = {
  modelId: '0xad410b3157d13dbfb8263e92914cfe5a75868ce68fd722d2f73c75ff8cc7378b',
  profileVersion: 1, taskType: TASK_TYPE.TEXT_GENERATION, payload: new TextEncoder().encode('trueopen-input'),
  inputBucket: 1, outputBudgetBucket: 1, generationParams: defaultGenerationParams(128n, 2_000n),
  amounts: {
    priceBid: amount('100000'), maxFee: amount('1000'),
    assignmentPriorityFee: amount('0'), txFeeReserve: amount('0'),
  },
  earliestSubmitHeight: 1_000n, orderExpireHeight: 2_000n, latencyClass: DEADLINE_LATENCY_CLASS.STANDARD,
};

function fakeChain(): ChainClient {
  return {
    async querySession(id) {
      return { sessionId: id, owner: USER, boundBuilder: ADDRS[0]!, nextExpectedSequence: 0n, lastActiveHeight: 0n, openPendingCount: 0n, status: 'ACTIVE', sessionKeyExpiryHeight: 0n, sessionKeySpendCap: '0', sessionKeySpent: '0', sessionKeySetHeight: 0n };
    },
    async querySessionNonce() { return { nextSessionNonce: 0n }; },
    async createSession() { return { sessionId: SESSION, owner: USER, nonce: 0n, status: 'MUTATION_STATUS_V1_APPLIED' }; },
    async cancelOrder(i) { return { taskId: 'task-1', cancelledSequence: i.orderSequence, nextExpectedSequence: i.orderSequence + 1n, status: 'MUTATION_STATUS_V1_APPLIED' }; },
    async updateSessionKey() { throw new Error('unused'); },
  };
}

/** hub stub: each Builder's descriptor first returns the stale fingerprint, then fresh after being re-read (or stays stale). */
function makeHub(afterReread: string) {
  const reads: Record<string, number> = {};
  const hub = {
    getLatestHeight: async (): Promise<bigint> => 1_000n,
    getBuilderSetAtHeight: async (): Promise<BuilderSetSnapshot> => snapshot,
    getBeacon: async (height: bigint): Promise<BeaconView> => ({
      height, blockHash: hexOf(0x14), randomnessHex: toHex(new Uint8Array(32).fill(0x01)), sourceTag: 'proposer_vrf_v1', verified: true,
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
    getServiceDescriptor: async (id: string): Promise<ServiceDescriptorRef> => {
      reads[id] = (reads[id] ?? 0) + 1;
      const hash = reads[id] === 1 ? STALE : afterReread;
      return {
        participantType: 'PARTICIPANT_TYPE_BUILDER', participantId: id, descriptorVersion: BigInt(reads[id]),
        endpoints: [{ endpointKind: 'SERVICE_ENDPOINT_KIND_NEXUS_GRPC', uri: `https://${id}:8443`, protocolVersion: 'v1', tlsPubkeyHash: hash }],
        descriptorHash: hexOf(0xaa), updatedHeight: 1n,
      };
    },
  } as never;
  return { hub, reads };
}

/**
 * transport stub: a connection with the stale fingerprint fails the handshake check - this is a
 * client-side socket-layer error (thrown by PinnedHttpsAgent, wrapped by Connect as
 * ConnectError.cause), not an error returned by the server, so the transport method rejects
 * directly; a fresh fingerprint is accepted.
 */
function pinAwareFactory(seen: { pins: string[] }) {
  return (_endpoint: string, tlsPubkeyHash = ''): Transport => {
    seen.pins.push(tlsPubkeyHash);
    if (tlsPubkeyHash !== FRESH) {
      const mismatch = new TrueOpenError('NEXUS_INGRESS', 'NEXUS_TLS_PUBKEY_MISMATCH', `presented ${FRESH}, descriptor commits ${tlsPubkeyHash}`);
      const wrapped = ConnectError.from(mismatch, Code.Unavailable);
      return { unary: () => Promise.reject(wrapped), stream: () => Promise.reject(wrapped) } as unknown as Transport;
    }
    return createRouterTransport(({ service }) => {
      service(IngressAPI, {
        async openTask(reqs: AsyncIterable<OpenTaskRequest>) {
          for await (const _f of reqs) { /* drain */ }
          return { taskId: '', accepted: true, reason: '', sessionId: SESSION };
        },
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
      } as any);
    });
  };
}

function makeClient(hub: unknown, seen: { pins: string[] }): TrueOpenClient {
  const factory = pinAwareFactory(seen);
  return new TrueOpenClient({
    chainId: 'trueopen-localnet-1', userAddress: USER, wallet,
      signatureChainId: 424242n, feeDenom: 'utrueopen',
    // The default transport used for construction is not counted in seen: openTask only goes through ingressTransportFactory.
    chain: fakeChain(), ingressTransport: pinAwareFactory({ pins: [] })('unused', FRESH),
    hub: hub as never, ingressTransportFactory: factory,
    nonce: () => new Uint8Array(32).fill(1),
  });
}

describe('openTask: re-reads the descriptor and retries once on a fingerprint mismatch', () => {
  it('when the fingerprint changed after re-reading, retries with the new fingerprint and gets accepted; each Builder is re-read only once', async () => {
    const { hub, reads } = makeHub(FRESH);
    const seen = { pins: [] as string[] };
    const res = await makeClient(hub, seen).openTask({ sessionId: SESSION, orderSequence: 3n, order, idempotencyKey: 'idem-1' });

    expect(res.accepted).toBe(true);
    // 3 endpoints: one stale failure plus one fresh success each.
    expect(seen.pins.filter((p) => p === STALE)).toHaveLength(1);
    expect(seen.pins.filter((p) => p === FRESH)).toHaveLength(1);
    expect(reads[ADDRS[0]!]).toBe(2);
    // Only the dispatching Builder's descriptor is resolved.
    for (const address of ADDRS.slice(1)) expect(reads[address]).toBeUndefined();
  });

  it('when the fingerprint did not change after re-reading, does not retry again, and the original error stays in the details', async () => {
    const { hub, reads } = makeHub(STALE);
    const seen = { pins: [] as string[] };
    await expect(
      makeClient(hub, seen).openTask({ sessionId: SESSION, orderSequence: 3n, order, idempotencyKey: 'idem-1' }),
    ).rejects.toMatchObject({ code: 'TASK_BUILDER_ALL_ENDPOINTS_FAILED' });
    expect(seen.pins).toHaveLength(1); // no second connection
    expect(reads[ADDRS[0]!]).toBe(2); // re-read once
    for (const address of ADDRS.slice(1)) expect(reads[address]).toBeUndefined();
  });
});

describe('openTask fingerprint re-read with config.chainReadCache', () => {
  it('re-reads past the cache and drops the stale descriptor for the next order', async () => {
    const { hub, reads } = makeHub(FRESH);
    const seen = { pins: [] as string[] };
    const client = new TrueOpenClient({
      chainId: 'trueopen-localnet-1', userAddress: USER, wallet, signatureChainId: 424242n, feeDenom: 'utrueopen',
      chain: fakeChain(), ingressTransport: pinAwareFactory({ pins: [] })('unused', FRESH),
      hub: hub as never, ingressTransportFactory: pinAwareFactory(seen), chainReadCache: true,
    });
    await client.openTask({ sessionId: SESSION, orderSequence: 3n, order, idempotencyKey: 'idem-1' });
    expect(reads[ADDRS[0]!]).toBe(2);
    expect(seen.pins).toEqual([STALE, FRESH]);
    await client.openTask({ sessionId: SESSION, orderSequence: 4n, order, idempotencyKey: 'idem-2' });
    // The next order reads the descriptor afresh (now FRESH) instead of the cached stale one.
    expect(reads[ADDRS[0]!]).toBe(3);
    expect(seen.pins).toEqual([STALE, FRESH, FRESH]);
  });
});
