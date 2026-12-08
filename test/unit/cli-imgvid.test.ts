import { describe, it, expect, vi } from 'vitest';
import { readFileSync, mkdtempSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { CliConfig } from '../../src/cli/config';

const calls = { prepare: [] as Record<string, unknown>[], openTask: [] as Record<string, unknown>[], needs: [] as unknown[], fetches: [] as Record<string, unknown>[] };
const SPEC = { width: 1024, height: 1024, frames: null, steps: 20, batchCap: 4, workUnits: 260 };
const QUOTE = { maxOutputTokens: 260n, priceBid: 1_000_000_000n, referencePrice: 1_000_000_000n, inferenceFee: 260_000n, verifyFee: 26_000n, orderValue: 286_000n, minOrderValue: 100_000n, routingFeeMax: 0n, modelRevenueMax: 0n, txFeeReserve: 0n, requiredMaxFee: 286_000n, workUnits: 260n };
const FILE = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 1, 2, 3]);

vi.mock('../../src/cli/context', () => ({
  buildContext: vi.fn(async (_cfg: unknown, _m: unknown, needs: unknown) => {
    calls.needs.push(needs);
    const client = {
      prepareImgvidOrder: async (p: Record<string, unknown>) => {
        calls.prepare.push(p);
        const seed = (p['seed'] as bigint | undefined) ?? 42n;
        return {
          taskType: 5, payload: new TextEncoder().encode(`{"seed":"${seed}"}`), generationParams: { maxOutputTokens: 260n }, inputMediaType: 'application/json',
          spec: SPEC, input: { prompt: p['prompt'], negativePrompt: p['negativePrompt'] ?? '', seed, guidanceMilli: p['guidanceMilli'] },
          registration: { registered: { name: 'sana' }, openSpecs: [SPEC] },
          quote: { ...QUOTE, ...(p['priceBid'] !== undefined ? { priceBid: p['priceBid'] } : {}) },
        };
      },
      openTask: async (p: Record<string, unknown>) => { calls.openTask.push(p); return { accepted: true, taskId: 't' }; },
      resolveOutputTrustAnchors: async () => ({ taskId: 't', taskHash: 'c'.repeat(64), outputHash: 'e'.repeat(64) }),
      fetchGeneratedFile: async (p: Record<string, unknown>) => {
        calls.fetches.push(p);
        if (p['builderAddress'] === 'b1') throw new Error('not here');
        return { bytes: FILE, mediaType: 'image/png', outputHash: `0x${'e'.repeat(64)}`, taskHash: `0x${'c'.repeat(64)}`, sizeBytes: 7n, builderAddress: 'b2', workUnits: 260n };
      },
    };
    return {
      client, clientFor: () => client, hub: { getLatestHeight: async () => 1000n },
      nexusEndpoints: [{ serviceEndpoint: 'https://b1', tlsPubkeyHash: '', builderAddress: 'b1' }, { serviceEndpoint: 'https://b2', tlsPubkeyHash: '', builderAddress: 'b2' }],
      dispose: async () => {},
    };
  }),
}));

const { cmdOrderSubmitImgvid } = await import('../../src/cli/commands/order');
const { cmdOutputGetFile } = await import('../../src/cli/commands/output');
const cfg = { stateDir: mkdtempSync(join(tmpdir(), 'trueopen-imgvid-')) } as unknown as CliConfig;
const MODEL = `0x${'e4'.repeat(32)}`;
const base = { model: MODEL, workUnits: '260', prompt: 'a red fox', guidanceMilli: '4500' };

describe('order submit-imgvid', () => {
  it('--quote-only prices the order from the registry without a key, a session or a send', async () => {
    const r = await cmdOrderSubmitImgvid(cfg, '', { ...base, quoteOnly: true }) as Record<string, unknown>;
    expect(calls.needs.at(-1)).toEqual({ manifest: true });
    expect(r).toMatchObject({ entry: 'sana', taskType: 5, spec: SPEC, quote: QUOTE, maxFee: 286_000n, input: { seed: '42', guidanceMilli: 4500 } });
    expect(calls.openTask).toHaveLength(0);
  });

  it('submits with the quote\'s price and requiredMaxFee, the order window from the latest height, and the input media type', async () => {
    const r = await cmdOrderSubmitImgvid(cfg, 'mnemonic', { ...base, session: 's', seq: '3', txFeeReserve: '500', expireBlocks: '200', negativePrompt: 'blurry' }) as Record<string, unknown>;
    expect(calls.needs.at(-1)).toMatchObject({ nexus: true, key: true, deterministic: true, manifest: true });
    const sent = calls.openTask.at(-1)!;
    expect(sent).toMatchObject({ sessionId: 's', orderSequence: 3n, idempotencyKey: 's:3', inputMediaType: 'application/json' });
    const order = sent['order'] as Record<string, unknown>;
    expect(order).toMatchObject({ modelId: MODEL, profileVersion: 1, taskType: 5, inputBucket: 1, outputBudgetBucket: 1, earliestSubmitHeight: 1000n, orderExpireHeight: 1200n, latencyClass: 2 });
    expect(order['amounts']).toEqual({ priceBid: { atomicUnits: '1000000000' }, maxFee: { atomicUnits: '286500' }, assignmentPriorityFee: { atomicUnits: '0' }, txFeeReserve: { atomicUnits: '500' } });
    expect(calls.prepare.at(-1)).toMatchObject({ modelId: MODEL, profileVersion: 1n, workUnits: 260n, prompt: 'a red fox', negativePrompt: 'blurry', guidanceMilli: 4500 });
    expect(r).toMatchObject({ accepted: true, taskId: 't', imgvid: { quote: QUOTE } });
  });

  it('passes --seed and --price-bid through, defaults the key to the input hash, and refuses a missing session', async () => {
    await cmdOrderSubmitImgvid(cfg, 'mnemonic', { ...base, session: 's', seed: '7', priceBid: '300000000', maxFee: '99999' });
    expect(calls.prepare.at(-1)).toMatchObject({ seed: 7n, priceBid: 300_000_000n });
    const sent = calls.openTask.at(-1)!;
    expect(sent['orderSequence']).toBeUndefined();
    expect(sent['idempotencyKey']).toMatch(/^s:0x[0-9a-f]{64}$/);
    expect((sent['order'] as { amounts: { maxFee: { atomicUnits: string } } }).amounts.maxFee.atomicUnits).toBe('99999');
    await expect(cmdOrderSubmitImgvid(cfg, 'mnemonic', { ...base })).rejects.toMatchObject({ code: 'CLI_ARGUMENT_INVALID' });
    await expect(cmdOrderSubmitImgvid(cfg, 'mnemonic', { ...base, session: 's', guidanceMilli: '4.5' })).rejects.toMatchObject({ code: 'CLI_ARGUMENT_INVALID' });
    await expect(cmdOrderSubmitImgvid(cfg, 'mnemonic', { model: MODEL, workUnits: '260', guidanceMilli: '4500', session: 's' })).rejects.toMatchObject({ code: 'CLI_ARGUMENT_INVALID' });
  });
});

describe('output get-file', () => {
  it('tries the Builders in turn and writes the verified file', async () => {
    const out = join(cfg.stateDir, 'fox.png');
    const r = await cmdOutputGetFile(cfg, 'mnemonic', 's', `0x${'d'.repeat(64)}`, { out }) as Record<string, unknown>;
    expect(calls.fetches.map((f) => f['builderAddress'])).toEqual(['b1', 'b2']);
    expect(r).toMatchObject({ builderAddress: 'b2', mediaType: 'image/png', sizeBytes: '7', workUnits: '260', savedTo: out });
    expect(new Uint8Array(readFileSync(out))).toEqual(FILE);
    expect(existsSync(out)).toBe(true);
  });
});
