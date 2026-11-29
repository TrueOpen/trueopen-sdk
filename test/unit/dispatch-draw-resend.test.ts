import { describe, it, expect, vi } from 'vitest';
import { secp256k1 } from '@noble/curves/secp256k1';
import { DispatchRecordStatusV1 } from '../../src/gen/task/v1/dispatch_pb.js';
import { dispatchResultHeaderDigest, dropStaleDispatchReads, verifyDispatchResultHeader } from '../../src/output/dispatch-proof';
import type { VerifyDispatchResultHeaderParams } from '../../src/output/dispatch-proof';
import { DispatchDrawCache } from '../../src/output/dispatch-draw';
import { hash32Text } from '../../src/codec/hash32';
import { TrueOpenError } from '../../src/errors/errors';
import type { ServiceKeyBinding } from '../../src/types/hub';
import { DRAW_MODEL_ID, DRAW_PROFILE_VERSION, WIRE_VECTOR_PRIV, wireVectorHeader } from '../helpers/dispatch-draw-fixture';

// Every VRF verification hashes its input to the curve exactly once, so counting those calls
// counts the VRF verifications the SDK makes.
const vrf = vi.hoisted(() => ({ hashToCurveCalls: 0 }));
vi.mock('@noble/curves/ed25519', async (importOriginal) => {
  const real = await importOriginal<typeof import('@noble/curves/ed25519')>();
  const encodeToCurve: typeof real.encodeToCurve = (msg, options) => {
    vrf.hashToCurveCalls += 1;
    return real.encodeToCurve(msg, options);
  };
  return { ...real, encodeToCurve };
});

describe('a header re-sent for the same ticket', () => {
  it('costs no chain read and no VRF computation', async () => {
    const fx = wireVectorHeader();
    const chain = fx.chain();
    const keyReads: string[] = [];
    // As the stream does: each signer's key is read once.
    const bindings = new Map<string, Promise<ServiceKeyBinding>>();
    const keys = {
      getCurrentServiceKey(pt: string, addr: string): Promise<ServiceKeyBinding> {
        const k = `${pt}/${addr}`;
        let read = bindings.get(k);
        if (read === undefined) {
          keyReads.push(k);
          read = Promise.resolve({
            participantType: pt, operatorAddress: addr, serviceAddress: addr, servicePubKey: secp256k1.getPublicKey(WIRE_VECTOR_PRIV, true),
            status: 'ACTIVE', serviceAuthorizationNonce: 1n,
          });
          bindings.set(k, read);
        }
        return read;
      },
    } as VerifyDispatchResultHeaderParams['keys'];
    const first = fx.header();
    const params: VerifyDispatchResultHeaderParams = {
      chainId: fx.order.chainId, sessionId: hash32Text(fx.order.sessionId), taskId: hash32Text(first.taskId), taskHash: hash32Text(first.winnerTicket!.taskHash),
      builders: [fx.target.builder], keys, earliestSubmitHeight: fx.order.earliestSubmitHeight, orderSequence: fx.order.orderSequence,
      modelId: DRAW_MODEL_ID, profileVersion: DRAW_PROFILE_VERSION, draw: chain.reader, drawCache: new DispatchDrawCache(),
    };

    vrf.hashToCurveCalls = 0;
    const pending = await verifyDispatchResultHeader(first, params);
    expect(pending.recordStatus).toBe('PENDING');
    expect(vrf.hashToCurveCalls).toBe(1);
    expect(chain.reads).toHaveLength(5);
    expect(keyReads).toHaveLength(2);

    // The Builder re-signs the header when the record lands: same ticket, another header.
    const recorded = fx.header();
    recorded.recordStatus = DispatchRecordStatusV1.RECORDED;
    recorded.builderServiceSignature = new Uint8Array();
    recorded.builderServiceSignature = fx.sign(dispatchResultHeaderDigest(recorded));
    const second = await verifyDispatchResultHeader(recorded, params);
    expect(second.recordStatus).toBe('RECORDED');
    expect(second.dispatchTicketHash).toBe(pending.dispatchTicketHash);
    // And the first one again, as at a resubscription.
    await verifyDispatchResultHeader(fx.header(), params);

    expect(vrf.hashToCurveCalls).toBe(1);
    expect(chain.reads).toHaveLength(5);
    expect(keyReads).toHaveLength(2);

    // Without the cache every header is verified from scratch.
    const { drawCache: _unused, ...uncached } = params;
    await verifyDispatchResultHeader(fx.header(), uncached);
    expect(vrf.hashToCurveCalls).toBe(2);
    expect(chain.reads).toHaveLength(10);
  });
});

describe('a failed header verification on one stream', () => {
  it('drops only what may be stale, so a verified ticket re-sent elsewhere costs no chain read', async () => {
    const fx = wireVectorHeader();
    const chain = fx.chain();
    let keyReads = 0;
    const keys = {
      getCurrentServiceKey(pt: string, addr: string): Promise<ServiceKeyBinding> {
        keyReads += 1;
        return Promise.resolve({
          participantType: pt, operatorAddress: addr, serviceAddress: addr, servicePubKey: secp256k1.getPublicKey(WIRE_VECTOR_PRIV, true),
          status: 'ACTIVE', serviceAuthorizationNonce: 1n,
        });
      },
    } as VerifyDispatchResultHeaderParams['keys'];
    const drawCache = new DispatchDrawCache();
    const first = fx.header();
    const params: VerifyDispatchResultHeaderParams = {
      chainId: fx.order.chainId, sessionId: hash32Text(fx.order.sessionId), taskId: hash32Text(first.taskId), taskHash: hash32Text(first.winnerTicket!.taskHash),
      builders: [fx.target.builder], keys, earliestSubmitHeight: fx.order.earliestSubmitHeight, orderSequence: fx.order.orderSequence,
      modelId: DRAW_MODEL_ID, profileVersion: DRAW_PROFILE_VERSION, draw: chain.reader, drawCache,
    };
    vrf.hashToCurveCalls = 0;
    await verifyDispatchResultHeader(first, params);
    expect(chain.reads).toHaveLength(5);
    expect(vrf.hashToCurveCalls).toBe(1);

    const vrfInvalid = new TrueOpenError('DATA', 'DATA_OUTPUT_DISPATCH_VRF_INVALID', 'bad proof');
    const serviceKeys = { cleared: 0, clear() { this.cleared += 1; } };

    // Another stream's bad header, from another Builder.
    const other = fx.header();
    other.winnerTicket!.builderAddress = 'trueopen1anotherbuilderxxxxxxxxxxxxxxxxxxxxxxxxx';
    expect(dropStaleDispatchReads(vrfInvalid, other, serviceKeys, drawCache)).toBe(true);
    // And one naming the same Builder: its VRF key is forgotten, the verified ticket is kept.
    expect(dropStaleDispatchReads(vrfInvalid, fx.header(), serviceKeys, drawCache)).toBe(true);
    expect(serviceKeys.cleared).toBe(0);

    await verifyDispatchResultHeader(fx.header(), params);
    expect(chain.reads).toHaveLength(5);
    expect(vrf.hashToCurveCalls).toBe(1);

    // A service key error clears the stream's service keys and nothing of the draw.
    const keyError = new TrueOpenError('DATA', 'DATA_OUTPUT_DISPATCH_SIGNATURE_INVALID', 'bad signature');
    expect(dropStaleDispatchReads(keyError, fx.header(), serviceKeys, drawCache)).toBe(true);
    expect(serviceKeys.cleared).toBe(1);
    await verifyDispatchResultHeader(fx.header(), params);
    expect(chain.reads).toHaveLength(5);
    expect(vrf.hashToCurveCalls).toBe(1);

    // Any other error is not retried.
    expect(dropStaleDispatchReads(new TrueOpenError('DATA', 'DATA_OUTPUT_DISPATCH_VRF_EPOCH_MISMATCH', 'x'), fx.header(), serviceKeys, drawCache)).toBe(false);
    expect(dropStaleDispatchReads(new Error('x'), fx.header(), serviceKeys, drawCache)).toBe(false);
    expect(keyReads).toBeGreaterThan(0);
  });
});
