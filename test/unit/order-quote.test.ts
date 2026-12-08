import { describe, it, expect } from 'vitest';
import { orderQuote, inferTimeoutBlocks } from '../../src/order/order-quote';
import { TrueOpenClient } from '../../src/client';
import { HubReader } from '../../src/transport/hub-reader';
import { RestChainReader } from '../../src/transport/rest-chain-reader';
import type { FetchLike, FetchResponse } from '../../src/transport/rest-chain-reader';

const PRICING = { initialOutputPrice: 1_000_000_000n, minOrderValue: 100_000n, verifyRatioBps: 1_000n };
const RATES = { feeRuleVersion: 3n, routingFeeBps: 200n, modelRevenueBps: 300n };
// devnet 2026-12-07: one step that covers every count.
const DEVNET_ENTRIES = [{ upperWorkUnitsInclusive: 18446744073709551615n, timeoutBlocks: 100000n }];

describe('orderQuote (price and timeout before signing)', () => {
  it('quotes at the reference price by default, with the fee rule 3 maxima and the timeout step', () => {
    const q = orderQuote({ pricing: PRICING, maxOutputTokens: 260, feeRates: RATES, timeoutEntries: DEVNET_ENTRIES, txFeeReserve: 7_500n });
    expect(q).toEqual({
      maxOutputTokens: 260n, priceBid: 1_000_000_000n, referencePrice: 1_000_000_000n,
      inferenceFee: 260_000n, verifyFee: 26_000n, orderValue: 286_000n, minOrderValue: 100_000n,
      routingFeeMax: 5_200n, modelRevenueMax: 7_800n, txFeeReserve: 7_500n, requiredMaxFee: 306_500n,
      feeRates: RATES, inferTimeoutBlocks: 100000n,
    });
    // At another bid, and without rates or a bucket: the maxima are 0 and the timeout unknown.
    const cheap = orderQuote({ pricing: PRICING, maxOutputTokens: 260n, priceBid: 300_000_000n });
    expect(cheap).toMatchObject({ priceBid: 300_000_000n, inferenceFee: 78_000n, routingFeeMax: 0n, requiredMaxFee: 85_800n });
    expect(cheap.feeRates).toBeUndefined();
    expect(cheap.inferTimeoutBlocks).toBeUndefined();
  });

  it('inferTimeoutBlocks takes the first step whose bound covers the count, whatever the order given', () => {
    const steps = [
      { upperWorkUnitsInclusive: 4_000n, timeoutBlocks: 300n },
      { upperWorkUnitsInclusive: 500n, timeoutBlocks: 100n },
      { upperWorkUnitsInclusive: 80_000n, timeoutBlocks: 2_000n },
    ];
    expect(inferTimeoutBlocks(steps, 260)).toBe(100n);
    expect(inferTimeoutBlocks(steps, 500n)).toBe(100n);
    expect(inferTimeoutBlocks(steps, 501n)).toBe(300n);
    expect(inferTimeoutBlocks(steps, 74_000n)).toBe(2_000n);
    // No step covers it: the chain refuses such an order.
    expect(inferTimeoutBlocks(steps, 80_001n)).toBeUndefined();
    expect(inferTimeoutBlocks([], 1n)).toBeUndefined();
  });
});

describe('the chain reads behind the quote', () => {
  const routes = (bodies: Record<string, unknown>): FetchLike => async (url: string): Promise<FetchResponse> => {
    const hit = Object.entries(bodies).find(([suffix]) => url.includes(suffix));
    return hit === undefined ? { ok: false, status: 404, json: async () => ({}) } : { ok: true, status: 200, json: async () => hit[1] };
  };

  it('HubReader reads the TIMEOUT bucket steps (devnet shape)', async () => {
    const hub = new HubReader({ baseUrl: 'http://n', fetch: routes({ '/timeout_bucket/default': {
      bucket: {
        bucket_hash: `0x${'58'.repeat(32)}`, bucket_key: 'default', bucket_kind: 'BUCKET_KIND_TIMEOUT', effective_height: '1', encoded_size_bytes: 52,
        entry_count: 1, schema_version: 1, timeout_entries: { entries: [{ timeout_blocks: '100000', upper_work_units_inclusive: '18446744073709551615' }] }, version: '1',
      },
      current_version: '1',
    } }) });
    const b = await hub.getParameterBucket('BUCKET_KIND_TIMEOUT');
    expect(b).toMatchObject({ currentVersion: 1n, timeoutEntries: DEVNET_ENTRIES });
    // An empty bucket has no steps.
    const empty = new HubReader({ baseUrl: 'http://n', fetch: routes({ '/timeout_bucket/default': { bucket: { bucket_kind: 'BUCKET_KIND_TIMEOUT', bucket_key: 'default', version: '1' }, current_version: '1' } }) });
    expect((await empty.getParameterBucket('BUCKET_KIND_TIMEOUT')).timeoutEntries).toEqual([]);
  });

  it('RestChainReader reads the receipt\'s generated_token_count, 0 when protojson omits it', async () => {
    const receipt = (extra: Record<string, unknown>) => ({ receipt: {
      task_id: `0x${'d'.repeat(64)}`, winner_worker: 'trueopen1w', infer_receipt_hash: `0x${'e'.repeat(64)}`, output_hash: `0x${'f'.repeat(64)}`,
      output_size_bytes: '37', output_leaf_count: '1', ...extra,
    } });
    const read = (extra: Record<string, unknown>) => new RestChainReader({ baseUrl: 'http://n', fetch: routes({ '/infer_receipt': receipt(extra) }) }).queryInferReceipt(`0x${'d'.repeat(64)}`);
    expect((await read({ generated_token_count: '260' }))?.generatedTokenCount).toBe(260n);
    expect((await read({}))?.generatedTokenCount).toBe(0n);
  });

  it('TrueOpenClient.quoteOrder reads the profile pricing, the rates and the bucket, or takes the pricing', async () => {
    const asked: string[] = [];
    const hub = {
      getLatestHeight: async () => 1n,
      getProfile: async (id: string, v: bigint) => { asked.push(`profile ${id.slice(0, 6)}/${v}`); return { pricing: PRICING }; },
      getTaskFeeRates: async () => { asked.push('rates'); return RATES; },
      getParameterBucket: async () => { asked.push('bucket'); return { bucketKind: 'BUCKET_KIND_TIMEOUT', bucketKey: 'default', version: 1n, currentVersion: 1n, effectiveHeight: 1n, timeoutEntries: DEVNET_ENTRIES }; },
    } as never;
    const base = { chainId: 'trueopen-localnet-1', userAddress: 'trueopen1jah6xx0ve056wgl3cxlxhe393ywwwyuamfl037', wallet: { signTypedData: async () => new Uint8Array(65) }, chain: {} as never, ingressTransport: {} as never };
    const q = await new TrueOpenClient({ ...base, hub }).quoteOrder({ modelId: `0x${'ab'.repeat(32)}`, profileVersion: 1n, maxOutputTokens: 260 });
    expect(q).toMatchObject({ inferenceFee: 260_000n, routingFeeMax: 5_200n, modelRevenueMax: 7_800n, requiredMaxFee: 299_000n, inferTimeoutBlocks: 100000n });
    expect(asked).toEqual(['profile 0xabab/1', 'rates', 'bucket']);
    // With the pricing in hand and no hub: the inference charge and the verify share only.
    const bare = await new TrueOpenClient(base).quoteOrder({ pricing: PRICING, maxOutputTokens: 260n, priceBid: 2_000n });
    expect(bare).toMatchObject({ inferenceFee: 0n, orderValue: 0n, requiredMaxFee: 0n });
    expect(bare.inferTimeoutBlocks).toBeUndefined();
    await expect(new TrueOpenClient(base).quoteOrder({ maxOutputTokens: 1n })).rejects.toMatchObject({ code: 'SDK_LOCAL_PROFILE_UNREADABLE' });
  });
});
