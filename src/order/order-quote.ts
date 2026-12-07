import { orderAdmissionCosts } from './task-order-input';
import type { ProfilePricing, TaskFeeRates, TimeoutBucketEntry } from '../types/hub';

/**
 * What an order costs and how long its inference may take, before it is signed. The prices are
 * per million output units: tokens for a text profile, work units W for an image/video one
 * (wire#69 §4.1), so `maxOutputTokens` is the unit count in both cases.
 */
export interface OrderQuote {
  /** The order's max_output_tokens: tokens, or work units W. */
  readonly maxOutputTokens: bigint;
  /** The price quoted at, per million units. */
  readonly priceBid: bigint;
  /** The profile's reference price (initial_output_price), per million units. */
  readonly referencePrice: bigint;
  /** floor(maxOutputTokens x priceBid / 1e6), the Worker's maximum (the inference charge). */
  readonly inferenceFee: bigint;
  /** floor(inferenceFee x verify_ratio_bps / 1e4), the Verifier share. */
  readonly verifyFee: bigint;
  /** inferenceFee + verifyFee; the chain requires at least minOrderValue. */
  readonly orderValue: bigint;
  /** The profile's min_order_value. */
  readonly minOrderValue: bigint;
  /** Fee rule 3 maxima at the rates in force (0 without rates). */
  readonly routingFeeMax: bigint;
  readonly modelRevenueMax: bigint;
  readonly txFeeReserve: bigint;
  /** orderValue + routingFeeMax + modelRevenueMax + txFeeReserve: the smallest max_fee admission accepts. */
  readonly requiredMaxFee: bigint;
  /** The fee rates the maxima were computed at, when known. */
  readonly feeRates?: TaskFeeRates;
  /**
   * The inference timeout the chain gives the order, from the timeout bucket's step that covers
   * maxOutputTokens; absent when no step does (the chain then refuses the order), or when the
   * bucket was not read.
   */
  readonly inferTimeoutBlocks?: bigint;
}

/** Pure quote from the profile's pricing and the chain's rates; the client's quoteOrder reads them. */
export function orderQuote(p: {
  readonly pricing: ProfilePricing;
  readonly maxOutputTokens: bigint | number;
  /** Defaults to the profile's reference price. */
  readonly priceBid?: bigint;
  readonly txFeeReserve?: bigint;
  readonly feeRates?: TaskFeeRates;
  readonly timeoutEntries?: readonly TimeoutBucketEntry[];
}): OrderQuote {
  const maxOutputTokens = BigInt(p.maxOutputTokens);
  const priceBid = p.priceBid ?? p.pricing.initialOutputPrice;
  const txFeeReserve = p.txFeeReserve ?? 0n;
  const costs = orderAdmissionCosts({
    maxOutputTokens,
    priceBid,
    verifyRatioBps: p.pricing.verifyRatioBps,
    txFeeReserve,
    ...(p.feeRates !== undefined ? { routingFeeBps: p.feeRates.routingFeeBps, modelRevenueBps: p.feeRates.modelRevenueBps } : {}),
  });
  const timeout = p.timeoutEntries === undefined ? undefined : inferTimeoutBlocks(p.timeoutEntries, maxOutputTokens);
  return {
    maxOutputTokens,
    priceBid,
    referencePrice: p.pricing.initialOutputPrice,
    inferenceFee: costs.workerMax,
    verifyFee: costs.verifyMax,
    orderValue: costs.orderValue,
    minOrderValue: p.pricing.minOrderValue,
    routingFeeMax: costs.routingFeeMax,
    modelRevenueMax: costs.modelRevenueMax,
    txFeeReserve,
    requiredMaxFee: costs.requiredMaxFee,
    ...(p.feeRates !== undefined ? { feeRates: p.feeRates } : {}),
    ...(timeout !== undefined ? { inferTimeoutBlocks: timeout } : {}),
  };
}

/**
 * The inference timeout of an order with `maxOutputTokens` output units under a TIMEOUT bucket:
 * the `timeout_blocks` of the first step (in ascending order of `upper_work_units_inclusive`)
 * whose bound is at least the count. Undefined when no step covers it: the chain refuses such an
 * order.
 */
export function inferTimeoutBlocks(entries: readonly TimeoutBucketEntry[], maxOutputTokens: bigint | number): bigint | undefined {
  const units = BigInt(maxOutputTokens);
  const step = [...entries]
    .sort((a, b) => (a.upperWorkUnitsInclusive < b.upperWorkUnitsInclusive ? -1 : a.upperWorkUnitsInclusive > b.upperWorkUnitsInclusive ? 1 : 0))
    .find((e) => e.upperWorkUnitsInclusive >= units);
  return step?.timeoutBlocks;
}
