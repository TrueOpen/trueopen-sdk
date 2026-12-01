import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { buildTaskOrder, defaultGenerationParams, orderAdmissionCosts, resolveTaskOrderContextWithBuilderSet } from '../../src/order/task-order-input';
import type { TaskOrderChainContext, TaskOrderContextReader, TaskOrderRequest } from '../../src/order/task-order-input';
import { TASK_TYPE, DEADLINE_LATENCY_CLASS } from '../../src/order/task-order';
import { checkSettlement, deriveSettlementItems, settlementItemsTotal } from '../../src/transport/settlement-items';
import type { SettlementItem, SettlementItemKind, SettlementPlanAmounts } from '../../src/transport/settlement-items';
import { RestChainReader } from '../../src/transport/rest-chain-reader';
import type { FetchLike, FetchResponse } from '../../src/transport/rest-chain-reader';
import { HubReader } from '../../src/transport/hub-reader';
import { TrueOpenClient } from '../../src/client';
import { TrueOpenError } from '../../src/errors/errors';
import { hash32Text } from '../../src/codec/hash32';

/** Anchor: wire testdata/v1/task/revenue_split_v1.json (fee rule 3, wire #66), read from the submodule. */
const VEC = JSON.parse(readFileSync('third_party/wire/testdata/v1/task/revenue_split_v1.json', 'utf8')) as {
  admission_cases: {
    name: string;
    inputs: Record<string, string | number>;
    expect: 'accept' | 'reject';
    worker_max?: string;
    verify_max?: string;
    order_value?: string;
    routing_fee_max?: string;
    model_revenue_max?: string;
    required_max_fee?: string;
  }[];
  item_cases: {
    name: string;
    plan: Record<string, unknown>;
    worker_operator_address: { bech32: string };
    session_owner: { bech32: string };
    worker_net_held_for_batch: boolean;
    items: { kind: string; beneficiary?: { bech32: string } | null; amount: string; held_for_batch: boolean }[];
  }[];
};

const big = (v: string | number | undefined): bigint => BigInt(v ?? 0);
const addr = (a: unknown): string => (a as { bech32: string }).bech32;

/** A vector plan in the SDK's shape. */
function planOf(p: Record<string, unknown>): SettlementPlanAmounts {
  const s = (k: string): string => String(p[k] ?? '0');
  return {
    feeRuleVersion: BigInt(p['fee_rule_version'] as number),
    workerGross: s('worker_gross'),
    workerMaintenance: s('worker_maintenance'),
    workerNet: s('worker_net'),
    workerVerifyShareGross: s('worker_verify_share_gross'),
    workerVerifyShareMaintenance: s('worker_verify_share_maintenance'),
    verifierPayouts: ((p['verifier_payouts'] as Record<string, unknown>[] | undefined) ?? []).map((v) => ({ operatorAddress: addr(v['operator_address']), net: String(v['net']) })),
    gasReimbursements: ((p['gas_reimbursements'] as Record<string, unknown>[] | undefined) ?? []).map((g) => ({ feePayer: addr(g['fee_payer']), reimbursedAmount: String(g['reimbursed_amount']) })),
    maintenanceFee: s('maintenance_fee'),
    unpaidSeatTotal: s('unpaid_seat_total'),
    routingFeeBps: Number(p['routing_fee_bps'] ?? 0),
    routingFeePayee: p['routing_fee_payee'] ? addr(p['routing_fee_payee']) : '',
    routingFee: s('routing_fee'),
    modelRevenueBps: Number(p['model_revenue_bps'] ?? 0),
    modelRevenuePayee: p['model_revenue_payee'] ? addr(p['model_revenue_payee']) : '',
    modelRevenue: s('model_revenue'),
    refundAmount: s('refund_amount'),
    originalReservedAmount: s('original_reserved_amount'),
  };
}

/** The vector's expected items in the SDK's shape. */
function itemsOf(c: (typeof VEC.item_cases)[number]): SettlementItem[] {
  return c.items.map((it) => ({
    kind: it.kind.replace('SETTLEMENT_ITEM_KIND_V1_', '') as SettlementItemKind,
    ...(it.beneficiary ? { beneficiary: it.beneficiary.bech32 } : {}),
    amount: it.amount,
    heldForBatch: it.held_for_batch,
  }));
}

describe('fee rule 3 admission (wire revenue_split_v1.json)', () => {
  it('reproduces every admission case', () => {
    expect(VEC.admission_cases.length).toBeGreaterThanOrEqual(6);
    for (const c of VEC.admission_cases) {
      const i = c.inputs;
      let costs: ReturnType<typeof orderAdmissionCosts> | undefined;
      try {
        costs = orderAdmissionCosts({
          maxOutputTokens: big(i['max_output_tokens']),
          priceBid: big(i['price_bid']),
          verifyRatioBps: big(i['verify_ratio_bps']),
          txFeeReserve: big(i['tx_fee_reserve']),
          routingFeeBps: big(i['routing_fee_bps']),
          modelRevenueBps: big(i['model_revenue_bps']),
        });
      } catch (e) {
        expect((e as TrueOpenError).code, c.name).toBe('SDK_LOCAL_ORDER_AMOUNT_OVERFLOW');
        expect(c.expect, c.name).toBe('reject');
        continue;
      }
      if (c.worker_max !== undefined) expect(costs.workerMax.toString(), c.name).toBe(c.worker_max);
      if (c.verify_max !== undefined) expect(costs.verifyMax.toString(), c.name).toBe(c.verify_max);
      if (c.order_value !== undefined) expect(costs.orderValue.toString(), c.name).toBe(c.order_value);
      if (c.routing_fee_max !== undefined) expect(costs.routingFeeMax.toString(), c.name).toBe(c.routing_fee_max);
      if (c.model_revenue_max !== undefined) expect(costs.modelRevenueMax.toString(), c.name).toBe(c.model_revenue_max);
      if (c.required_max_fee !== undefined) expect(costs.requiredMaxFee.toString(), c.name).toBe(c.required_max_fee);
      const admitted = costs.orderValue > 0n && costs.requiredMaxFee <= big(i['max_fee']);
      expect(admitted ? 'accept' : 'reject', c.name).toBe(c.expect);
    }
  });

  const ctx: TaskOrderChainContext = {
    chainId: 'trueopen-localnet-1',
    sessionAnchorHeight: 900n,
    builderSetId: 'genesis-1',
    builderSetHash: hash32Text(new Uint8Array(32).fill(0x15)),
    timeoutBucketVersion: 1n,
    generationLimits: {
      maxOutputTokens: 131_072n, topKMax: 1000n, stopSequenceMaxItems: 16n,
      stopSequenceMaxBytesEach: 128n, stopSequenceMaxTotalBytes: 1024n, stopTokenMaxItems: 64n,
    },
    feeRates: { feeRuleVersion: 3n, routingFeeBps: 30n, modelRevenueBps: 500n },
    latestHeight: 902n,
  };
  // contract_example_exact: 1200 tokens at price_bid 1e8, verify 20%, reserve 1000 -> 151360.
  const req = (maxFee: string): TaskOrderRequest => ({
    userAddress: 'trueopen1crqu9s7ychrv0jxfet9uenwwelgdr5knutsmxe',
    sessionId: hash32Text(new Uint8Array(32).fill(0x12)),
    orderSequence: 1n,
    modelId: '0xad410b3157d13dbfb8263e92914cfe5a75868ce68fd722d2f73c75ff8cc7378b',
    profileVersion: 1,
    taskType: TASK_TYPE.TEXT_GENERATION,
    payload: new TextEncoder().encode('revenue split'),
    inputBucket: 1,
    outputBudgetBucket: 1,
    generationParams: defaultGenerationParams(1200n, 2_000n),
    amounts: {
      priceBid: { atomicUnits: '100000000' }, maxFee: { atomicUnits: maxFee },
      assignmentPriorityFee: { atomicUnits: '0' }, txFeeReserve: { atomicUnits: '1000' },
    },
    earliestSubmitHeight: 900n,
    orderExpireHeight: 1_900n,
    latencyClass: DEADLINE_LATENCY_CLASS.STANDARD,
  });
  const pricing = { minOrderValue: 0n, verifyRatioBps: 2000n, initialOutputPrice: 0n };

  it('buildTaskOrder requires max_fee to cover both maxima at the context rates', () => {
    expect(() => buildTaskOrder(ctx, req('151360'), pricing)).not.toThrow();
    let err: unknown;
    try {
      buildTaskOrder(ctx, req('151359'), pricing);
    } catch (e) {
      err = e;
    }
    expect(err).toMatchObject({ code: 'SDK_LOCAL_MAX_FEE_TOO_LOW' });
    expect((err as Error).message).toBe(
      'order_value 144000 + routing_fee_max 360 + model_revenue_max 6000 + tx_fee_reserve 1000 = 151360 > max_fee 151359',
    );
    // Without rates (a chain before fee rule 3) the old inequality applies.
    const { feeRates: _drop, ...noRates } = ctx;
    expect(() => buildTaskOrder(noRates, req('145000'), pricing)).not.toThrow();
  });

  it('resolves the fee rates into the order context when the reader provides them', async () => {
    const reader: TaskOrderContextReader = {
      getLatestHeight: async () => 902n,
      getBuilderSetAtHeight: async () => ({ builderSetId: 'genesis-1', builderSetVersion: 1n, effectiveHeight: 1n, setHash: ctx.builderSetHash, builders: 'a', bodyStatus: 'ACTIVE' }) as never,
      getParameterBucket: async () => ({ currentVersion: 1n }) as never,
      getTaskGenerationLimits: async () => ctx.generationLimits,
      getTaskFeeRates: async () => ({ feeRuleVersion: 3n, routingFeeBps: 30n, modelRevenueBps: 500n }),
    };
    const res = await resolveTaskOrderContextWithBuilderSet(reader, 'trueopen-localnet-1');
    expect(res.context.feeRates).toEqual({ feeRuleVersion: 3n, routingFeeBps: 30n, modelRevenueBps: 500n });
    const { getTaskFeeRates: _g, ...withoutRates } = reader;
    expect((await resolveTaskOrderContextWithBuilderSet(withoutRates, 'trueopen-localnet-1')).context.feeRates).toBeUndefined();
  });
});

describe('HubReader.getTaskFeeRates', () => {
  const hub = (fee: unknown): HubReader =>
    new HubReader({
      baseUrl: 'http://node:1317',
      fetch: async (): Promise<FetchResponse> => ({ ok: true, status: 200, json: async () => ({ params: fee === undefined ? {} : { fee } }) }),
    });

  it('reads the rates, and absent fields as 0', async () => {
    expect(await hub({ fee_rule_version: '3', routing_fee_bps: 30, model_revenue_bps: 500 }).getTaskFeeRates()).toEqual({
      feeRuleVersion: 3n, routingFeeBps: 30n, modelRevenueBps: 500n,
    });
    expect(await hub({ fee_rule_version: '2', maintenance_rate_bps: 0 }).getTaskFeeRates()).toEqual({
      feeRuleVersion: 2n, routingFeeBps: 0n, modelRevenueBps: 0n,
    });
    expect(await hub(undefined).getTaskFeeRates()).toEqual({ feeRuleVersion: 0n, routingFeeBps: 0n, modelRevenueBps: 0n });
  });

  it('refuses a rate above 10000 bps or a malformed value', async () => {
    await expect(hub({ routing_fee_bps: 10_001 }).getTaskFeeRates()).rejects.toMatchObject({ code: 'CHAIN_QUERY_MALFORMED' });
    await expect(hub({ model_revenue_bps: -1 }).getTaskFeeRates()).rejects.toMatchObject({ code: 'CHAIN_QUERY_MALFORMED' });
  });
});

describe('settlement items (wire revenue_split_v1.json)', () => {
  it('derives every item case from its plan, and the items sum to the prepayment', () => {
    expect(VEC.item_cases.length).toBeGreaterThanOrEqual(4);
    for (const c of VEC.item_cases) {
      const plan = planOf(c.plan);
      const derived = deriveSettlementItems(plan, addr(c.worker_operator_address), addr(c.session_owner), c.worker_net_held_for_batch);
      expect(derived, c.name).toEqual(itemsOf(c));
      expect(settlementItemsTotal(derived).toString(), c.name).toBe(plan.originalReservedAmount);
    }
  });

  /** A QuerySettlement response in the gateway's JSON shape, built from an item case. */
  function restBody(c: (typeof VEC.item_cases)[number]): Record<string, unknown> {
    const p = c.plan;
    const amt = (v: unknown) => ({ atomic_units: String(v ?? '0') });
    const plan: Record<string, unknown> = {
      task_id: '0x' + '11'.repeat(32),
      fee_rule_version: String(p['fee_rule_version']),
      worker_gross: amt(p['worker_gross']),
      worker_maintenance: amt(p['worker_maintenance']),
      worker_net: amt(p['worker_net']),
      worker_verify_share_gross: amt(p['worker_verify_share_gross']),
      worker_verify_share_maintenance: amt(p['worker_verify_share_maintenance']),
      verifier_payouts: ((p['verifier_payouts'] as Record<string, unknown>[] | undefined) ?? []).map((v) => ({
        operator_address: addr(v['operator_address']), net: amt(v['net']),
      })),
      gas_reimbursements: ((p['gas_reimbursements'] as Record<string, unknown>[] | undefined) ?? []).map((g) => ({
        fee_payer: addr(g['fee_payer']), reimbursed_amount: amt(g['reimbursed_amount']),
      })),
      maintenance_fee: amt(p['maintenance_fee']),
      unpaid_seat_total: amt(p['unpaid_seat_total']),
      routing_fee_bps: Number(p['routing_fee_bps'] ?? 0),
      routing_fee_payee: p['routing_fee_payee'] ? addr(p['routing_fee_payee']) : '',
      routing_fee: amt(p['routing_fee']),
      model_revenue_bps: Number(p['model_revenue_bps'] ?? 0),
      model_revenue_payee: p['model_revenue_payee'] ? addr(p['model_revenue_payee']) : '',
      model_revenue: amt(p['model_revenue']),
      refund_amount: amt(p['refund_amount']),
      original_reserved_amount: amt(p['original_reserved_amount']),
    };
    return {
      settlement: { worker_operator_address: addr(c.worker_operator_address), worker_net_held_for_batch: c.worker_net_held_for_batch },
      plan,
      items: c.items.map((it) => ({
        kind: it.kind,
        beneficiary: it.beneficiary ? it.beneficiary.bech32 : '',
        amount: amt(it.amount),
        held_for_batch: it.held_for_batch,
      })),
    };
  }
  const readerOf = (body: unknown): RestChainReader => {
    const fetch: FetchLike = async (url): Promise<FetchResponse> =>
      url.endsWith('/settlement') ? { ok: true, status: 200, json: async () => body } : { ok: false, status: 404, json: async () => ({}) };
    return new RestChainReader({ baseUrl: 'http://node:1317', fetch, retry: { attempts: 1, baseDelayMs: 0 } });
  };

  it('reads QuerySettlement and checks the items against the plan and the prepayment', async () => {
    for (const c of VEC.item_cases) {
      const view = await readerOf(restBody(c)).querySettlement('0x' + '11'.repeat(32));
      expect(view.items, c.name).toEqual(itemsOf(c));
      expect(checkSettlement(view, addr(c.session_owner)), c.name).toEqual({
        itemsTotal: String(c.plan['original_reserved_amount']), balanced: true, itemsMatchPlan: true,
      });
      // Without the session owner only the total is checked.
      expect(checkSettlement(view)).toEqual({ itemsTotal: String(c.plan['original_reserved_amount']), balanced: true });
    }
  });

  it('reports an item the plan does not imply', async () => {
    const c = VEC.item_cases[0]!;
    const body = restBody(c);
    const items = body['items'] as { amount: { atomic_units: string } }[];
    items[0]!.amount = { atomic_units: (BigInt(items[0]!.amount.atomic_units) + 1n).toString() };
    const view = await readerOf(body).querySettlement('0x' + '11'.repeat(32));
    expect(checkSettlement(view, addr(c.session_owner))).toMatchObject({ balanced: false, itemsMatchPlan: false });
  });

  it('refuses an unknown item kind and passes a not-found task through', async () => {
    const c = VEC.item_cases[0]!;
    const body = restBody(c);
    (body['items'] as { kind: string }[])[0]!.kind = 'SETTLEMENT_ITEM_KIND_V1_SOMETHING_ELSE';
    await expect(readerOf(body).querySettlement('0x' + '11'.repeat(32))).rejects.toMatchObject({ code: 'CHAIN_QUERY_MALFORMED' });
    const gone: FetchLike = async () => ({ ok: false, status: 404, json: async () => ({}) });
    await expect(
      new RestChainReader({ baseUrl: 'http://node:1317', fetch: gone, retry: { attempts: 1, baseDelayMs: 0 } }).querySettlement('0x' + '11'.repeat(32)),
    ).rejects.toMatchObject({ code: 'CHAIN_QUERY_NOT_FOUND' });
  });

  it('getSettlement needs a task reader with querySettlement', async () => {
    const client = new TrueOpenClient({ chainId: 'trueopen-localnet-1', userAddress: 'trueopen1crqu9s7ychrv0jxfet9uenwwelgdr5knutsmxe' } as never);
    await expect(client.getSettlement('0x' + '11'.repeat(32))).rejects.toMatchObject({ code: 'SDK_LOCAL_SETTLEMENT_UNCONFIGURED' });
  });
});
