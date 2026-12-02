import { TrueOpenError } from '../errors/errors';

/**
 * Where the amounts of a settled task went (wire task/v1/settlement.proto, fee rule 3, wire #66 /
 * ADR-0043): `QuerySettlement` returns the plan and its `SettlementItemV1` list, and
 * `EventTaskSettled.items` carries the same list. The list is a pure function of the plan, the
 * Worker and session owner addresses and `worker_net_held_for_batch`, and is not hashed: the SDK
 * derives it again from the plan and compares, and checks that it sums to the user's prepayment
 * (`original_reserved_amount`).
 *
 * `QuerySettlement` serves a task only until it is compacted. After that the record is
 * `EventTaskSettled.items`, and a kept plan can be checked against the terminal summary's
 * `settlement_plan_hash`.
 */

/** SettlementItemKindV1 without its `SETTLEMENT_ITEM_KIND_V1_` prefix, in the chain's list order. */
export const SETTLEMENT_ITEM_KINDS = [
  'WORKER_INFERENCE',
  'WORKER_VERIFY_SHARE',
  'VERIFIER_FEE',
  'ROUTING_FEE',
  'MODEL_REVENUE',
  'GAS_REIMBURSEMENT',
  'NETWORK_FEE',
  'UNPAID_SEAT',
  'REFUND',
] as const;
export type SettlementItemKind = (typeof SETTLEMENT_ITEM_KINDS)[number];

/** task.v1.SettlementItemV1. */
export interface SettlementItem {
  readonly kind: SettlementItemKind;
  /** Bech32 address; absent for NETWORK_FEE and UNPAID_SEAT. */
  readonly beneficiary?: string;
  /** Business-denom atomic units, a canonical decimal. */
  readonly amount: string;
  /** On the two Worker kinds: the Worker's net was held for its batch settlement. */
  readonly heldForBatch: boolean;
}

/** The SettlementPlanV1 fields the item list is derived from. */
export interface SettlementPlanAmounts {
  readonly feeRuleVersion: bigint;
  readonly workerGross: string;
  readonly workerMaintenance: string;
  readonly workerNet: string;
  readonly workerVerifyShareGross: string;
  readonly workerVerifyShareMaintenance: string;
  readonly verifierPayouts: readonly { readonly operatorAddress: string; readonly net: string }[];
  readonly gasReimbursements: readonly { readonly feePayer: string; readonly reimbursedAmount: string }[];
  readonly maintenanceFee: string;
  readonly unpaidSeatTotal: string;
  readonly routingFeeBps: number;
  readonly routingFeePayee: string;
  readonly routingFee: string;
  readonly modelRevenueBps: number;
  readonly modelRevenuePayee: string;
  readonly modelRevenue: string;
  readonly refundAmount: string;
  readonly originalReservedAmount: string;
}

/** A settled task as QuerySettlement reports it. */
export interface TaskSettlementView {
  /** Hash32 text. */
  readonly taskId: string;
  readonly plan: SettlementPlanAmounts;
  /** The items as the node returned them. */
  readonly items: readonly SettlementItem[];
  /** The Worker's operator address (the beneficiary of the Worker kinds), from the settlement state. */
  readonly workerOperatorAddress: string;
  readonly workerNetHeldForBatch: boolean;
}

function invalid(code: string, message: string): TrueOpenError {
  return new TrueOpenError('SDK_LOCAL', code, message);
}

function amount(field: string, v: string): bigint {
  if (!/^(0|[1-9][0-9]*)$/.test(v)) throw invalid('SDK_LOCAL_SETTLEMENT_INVALID', `${field} is not a canonical decimal: ${JSON.stringify(v)}`);
  return BigInt(v);
}

function minus(field: string, a: bigint, b: bigint): bigint {
  if (b > a) throw invalid('SDK_LOCAL_SETTLEMENT_INVALID', `${field} is negative (${a} - ${b})`);
  return a - b;
}

/**
 * The SettlementItemV1 list the chain derives from a plan (wire settlement.proto,
 * SettlementItemKindV1): ascending kind order, zero amounts omitted. Under fee rule 2 only the
 * Worker inference (whole worker_net), Verifier fees, gas reimbursements, network fee (whole
 * maintenance_fee) and refund appear. `sessionOwner` is the refund's beneficiary.
 */
export function deriveSettlementItems(
  plan: SettlementPlanAmounts,
  workerOperatorAddress: string,
  sessionOwner: string,
  workerNetHeldForBatch: boolean,
): SettlementItem[] {
  const rule3 = plan.feeRuleVersion === 3n;
  const out: SettlementItem[] = [];
  const push = (kind: SettlementItemKind, value: bigint, beneficiary: string | undefined, held = false): void => {
    if (value === 0n) return;
    out.push({ kind, ...(beneficiary !== undefined ? { beneficiary } : {}), amount: value.toString(), heldForBatch: held });
  };
  const shareGross = rule3 ? amount('worker_verify_share_gross', plan.workerVerifyShareGross) : 0n;
  const shareMaintenance = rule3 ? amount('worker_verify_share_maintenance', plan.workerVerifyShareMaintenance) : 0n;
  const inference = rule3
    ? minus(
        'worker inference net',
        minus('worker inference gross', amount('worker_gross', plan.workerGross), shareGross),
        minus('worker inference maintenance', amount('worker_maintenance', plan.workerMaintenance), shareMaintenance),
      )
    : amount('worker_net', plan.workerNet);
  push('WORKER_INFERENCE', inference, workerOperatorAddress, workerNetHeldForBatch);
  if (rule3) push('WORKER_VERIFY_SHARE', minus('worker verify share net', shareGross, shareMaintenance), workerOperatorAddress, workerNetHeldForBatch);
  plan.verifierPayouts.forEach((p, i) => push('VERIFIER_FEE', amount(`verifier_payouts[${i}].net`, p.net), p.operatorAddress));
  if (rule3) {
    push('ROUTING_FEE', amount('routing_fee', plan.routingFee), plan.routingFeePayee);
    push('MODEL_REVENUE', amount('model_revenue', plan.modelRevenue), plan.modelRevenuePayee);
  }
  plan.gasReimbursements.forEach((g, i) => push('GAS_REIMBURSEMENT', amount(`gas_reimbursements[${i}].reimbursed_amount`, g.reimbursedAmount), g.feePayer));
  const unpaid = rule3 ? amount('unpaid_seat_total', plan.unpaidSeatTotal) : 0n;
  push('NETWORK_FEE', minus('network fee', amount('maintenance_fee', plan.maintenanceFee), unpaid), undefined);
  if (rule3) push('UNPAID_SEAT', unpaid, undefined);
  push('REFUND', amount('refund_amount', plan.refundAmount), sessionOwner);
  return out;
}

/** The sum of the items. */
export function settlementItemsTotal(items: readonly SettlementItem[]): bigint {
  return items.reduce((sum, it) => sum + amount(`${it.kind} amount`, it.amount), 0n);
}

/** What checkSettlement found. */
export interface SettlementCheck {
  /** Σ items, a canonical decimal. */
  readonly itemsTotal: string;
  /** Σ items == original_reserved_amount (every amount of the prepayment is accounted for). */
  readonly balanced: boolean;
  /**
   * The node's items equal the list derived from the plan. Undefined when the refund's
   * beneficiary (the session owner) is not known, so the list cannot be derived.
   */
  readonly itemsMatchPlan?: boolean;
}

function sameItems(a: readonly SettlementItem[], b: readonly SettlementItem[]): boolean {
  return (
    a.length === b.length &&
    a.every((x, i) => {
      const y = b[i]!;
      return x.kind === y.kind && (x.beneficiary ?? '') === (y.beneficiary ?? '') && x.amount === y.amount && x.heldForBatch === y.heldForBatch;
    })
  );
}

/**
 * Checks a settled task: the items sum to the prepayment, and, given the session owner, they are
 * the list the plan implies. It only reports; acting on a mismatch is the caller's.
 */
export function checkSettlement(view: TaskSettlementView, sessionOwner?: string): SettlementCheck {
  const total = settlementItemsTotal(view.items);
  const balanced = total === amount('original_reserved_amount', view.plan.originalReservedAmount);
  if (sessionOwner === undefined) return { itemsTotal: total.toString(), balanced };
  const derived = deriveSettlementItems(view.plan, view.workerOperatorAddress, sessionOwner, view.workerNetHeldForBatch);
  return { itemsTotal: total.toString(), balanced, itemsMatchPlan: sameItems(view.items, derived) };
}
