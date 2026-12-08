import { describe, it, expect } from 'vitest';
import { TrueOpenClient } from '../../src/client';
import { CLIENT_FEATURES, missingClientConfig } from '../../src/client-features';

const base = {
  chainId: 'trueopen-localnet-1', userAddress: 'trueopen1jah6xx0ve056wgl3cxlxhe393ywwwyuamfl037',
  wallet: { signTypedData: async () => new Uint8Array(65) }, chain: {} as never, ingressTransport: {} as never,
};
const fn = async () => { throw new Error('unused'); };

describe('client features: configuration checked at construction', () => {
  it('names every missing reader method or option, per feature', () => {
    expect(missingClientConfig({}, 'output')).toEqual(['config.taskReader.queryTask', 'config.taskReader.queryInferReceipt', 'config.hub.getCurrentServiceKey']);
    expect(missingClientConfig({ hub: { getProfile: fn } }, 'imgvid')).toEqual(['config.manifestSource']);
    expect(missingClientConfig({ hub: { getProfile: fn }, manifestSource: {} }, 'imgvid')).toEqual([]);
    expect(missingClientConfig({ taskReader: { queryTaskBuilders: fn }, hub: { getServiceDescriptor: fn } }, 'builder-routing')).toEqual(['config.ingressTransportFactory']);
    expect(missingClientConfig({ chain: { resumeCreateSession: fn } }, 'tx-resume')).toEqual(['config.chain.resumeCreateIsolatedSession']);
    for (const f of CLIENT_FEATURES) expect(Array.isArray(missingClientConfig({}, f))).toBe(true);
    expect(() => missingClientConfig({}, 'nope' as never)).toThrow(RangeError);
  });

  it('the constructor refuses a configuration that cannot serve a requested feature, and missingConfigFor reports it', () => {
    expect(() => new TrueOpenClient({ ...base, features: ['settlement', 'manifest'] })).toThrow(expect.objectContaining({
      code: 'SDK_LOCAL_CONFIG_INCOMPLETE',
      message: expect.stringContaining('settlement: config.taskReader.querySettlement, manifest: config.manifestSource'),
    }));
    const client = new TrueOpenClient({ ...base, taskReader: { queryTask: fn, queryInferReceipt: fn, querySettlement: fn }, features: ['settlement'] });
    expect(client.missingConfigFor('settlement')).toEqual([]);
    expect(client.missingConfigFor('output')).toEqual(['config.hub.getCurrentServiceKey']);
    // Without `features` nothing is checked up front, as before.
    expect(() => new TrueOpenClient(base)).not.toThrow();
  });
});
