import { canonicalAccountAddressBytes } from '../codec/address';
import { sha256 } from '../codec/hash';
import { strictHash32 } from '../codec/hash32';
import { base64ToBytes, restHash32 } from '../codec/wire';
import { TrueOpenError } from '../errors/errors';
import { bytesEqual } from '../util/bytes';
import {
  DEFAULT_QUERY_RETRY,
  enumField,
  fetchChainJson,
  field,
  hash32Field,
  malformed,
  obj,
  optObj,
  raw,
  u64Field,
  withQueryRetry,
} from '../transport/rest-chain-reader';
import type { FetchResponse, QueryRetryPolicy } from '../transport/rest-chain-reader';
import { SHIELD_MAX_LEAVES, SHIELD_MERKLE_DEPTH, ShieldMerkleTree, parseCircuitVersion } from './notes';
import { isCanonicalFrBytes, isZero32 } from './poseidon';
import { ShieldCircuitKindV1 } from '../gen/shield/v1/shield_pb.js';

export interface ShieldParamsView {
  readonly schemaVersion: number;
  readonly shieldPaused: boolean;
  readonly shieldDenominations: readonly string[];
  readonly shieldRootHistoryBlocks: bigint;
  readonly shieldMinNoteAgeBlocks: bigint;
  readonly shieldPoolCap: string;
  readonly shieldDepositCapPerAddress: string;
  readonly shieldRelayFeeMax: string;
  readonly maxEncryptedMemoBytes: number;
  readonly maxShieldRefundInsertsPerBlock: number;
  readonly proofVerifyGasCost: bigint;
  readonly treeInsertGasCost: bigint;
  /** ShieldParamsMetaState; absent only when the node does not send it. */
  readonly meta?: ShieldParamsMetaView;
}

export interface ShieldParamsMetaView {
  readonly paramsVersion: bigint;
  /** Hash32 text (`0x` + 64 lowercase hex). */
  readonly paramsHash: string;
  readonly updatedHeight: bigint;
}

export interface ShieldPoolStatusView {
  readonly treeDepth: number;
  readonly nextLeafIndex: bigint;
  readonly currentRoot: string;
  readonly poolBalanceTotal: string;
  readonly pendingRefundCount: bigint;
  readonly shieldPaused: boolean;
}

export interface ShieldRefundProvenanceView {
  readonly sessionId: string;
  readonly payoutSeq: bigint;
}

export interface ShieldNoteLeafView {
  readonly leafIndex: bigint;
  /** Nonzero canonical BN254 Fr scalar as Hash32 text. */
  readonly noteCommitment: string;
  readonly insertedHeight: bigint;
  readonly encryptedMemoBase64: string;
  readonly refundProvenance?: ShieldRefundProvenanceView;
}

export interface ShieldNotesPageView {
  /** Ascending, contiguous leaf indexes. */
  readonly notes: readonly ShieldNoteLeafView[];
  /** Empty when the walk is complete. */
  readonly nextPageTokenBase64: string;
}

export interface ShieldMerkleProofView {
  readonly leafIndex: bigint;
  readonly noteCommitment: string;
  readonly root: string;
  readonly rootHeight: bigint;
  /** Exactly SHIELD_MERKLE_DEPTH canonical Fr siblings, level 0 first. */
  readonly pathElements: readonly string[];
  readonly leafCount: bigint;
}

export interface ShieldRootHistoryView {
  readonly known: boolean;
  readonly height: bigint;
  readonly leafCount: bigint;
  readonly spendable: boolean;
}

export interface ShieldNullifierView {
  readonly spent: boolean;
  readonly spentHeight: bigint;
}

/** Short names of shield.v1.ShieldCircuitKindV1 (proto prefix stripped). */
export type ShieldCircuitKind =
  | 'CREATE_SESSION'
  | 'DEPOSIT_SESSION'
  | 'MERGE_SPLIT'
  | 'WITHDRAW'
  | 'UNIVERSAL_JOIN_SPLIT';

export const SHIELD_CIRCUIT_KINDS: readonly ShieldCircuitKind[] = [
  'CREATE_SESSION',
  'DEPOSIT_SESSION',
  'MERGE_SPLIT',
  'WITHDRAW',
  'UNIVERSAL_JOIN_SPLIT',
];

/** Short names of shield.v1.ShieldCircuitStatusV1. */
export type ShieldCircuitStatus = 'ACTIVE' | 'WITHDRAW_ONLY' | 'DISABLED';

/** Parses a `ShieldCircuitKindV1` enum value, numeric tag (`1..5`), or REST enum string into `ShieldCircuitKind`. */
export function parseCircuitKind(
  value: string | number | ShieldCircuitKindV1,
  label = 'kind',
): ShieldCircuitKind {
  if (typeof value === 'number') {
    switch (value) {
      case ShieldCircuitKindV1.CREATE_SESSION:
        return 'CREATE_SESSION';
      case ShieldCircuitKindV1.DEPOSIT_SESSION:
        return 'DEPOSIT_SESSION';
      case ShieldCircuitKindV1.MERGE_SPLIT:
        return 'MERGE_SPLIT';
      case ShieldCircuitKindV1.WITHDRAW:
        return 'WITHDRAW';
      case ShieldCircuitKindV1.UNIVERSAL_JOIN_SPLIT:
        return 'UNIVERSAL_JOIN_SPLIT';
      default:
        throw invalidArg(`unknown ${label} enum number ${String(value)}`);
    }
  }
  if (typeof value === 'string') {
    const stripped = value.startsWith('SHIELD_CIRCUIT_KIND_V1_')
      ? value.slice('SHIELD_CIRCUIT_KIND_V1_'.length)
      : value;
    if ((SHIELD_CIRCUIT_KINDS as readonly string[]).includes(stripped)) {
      return stripped as ShieldCircuitKind;
    }
  }
  throw invalidArg(`unknown ${label} ${JSON.stringify(value)}`);
}

/** shield.v1.ShieldCircuitRecordV1. */
export interface ShieldCircuitView {
  readonly circuitVersion: number;
  readonly kind: ShieldCircuitKind;
  /** Short name of ShieldProofSystemV1, e.g. `GROTH16_BN254`. */
  readonly proofSystem: string;
  readonly inputCount: number;
  readonly outputCount: number;
  readonly publicInputCount: number;
  readonly status: ShieldCircuitStatus;
  readonly verifyingKey: Uint8Array;
  readonly verifyingKeyHash: string;
  readonly activatedHeight: bigint;
}

export interface ShieldCircuitsPageView {
  readonly circuits: readonly ShieldCircuitView[];
  readonly nextPageTokenBase64: string;
}

/** Page options for the paged Query.Notes / Query.Circuits reads (shared.v1.QueryPageRequestV1). */
export interface ShieldPageOptions {
  /** 0 or absent uses the node's max_query_page_limit. */
  readonly limit?: number;
  /** next_page_token of the previous page; the other request fields must not change between pages. */
  readonly pageTokenBase64?: string;
  readonly signal?: AbortSignal;
}

/** fetch as the reader calls it; globalThis.fetch fits. */
export type ShieldFetchLike = (url: string, init?: { readonly signal?: AbortSignal }) => Promise<FetchResponse>;

export const SHIELD_LINKABLE_QUERY_BLOCKED = 'SHIELD_LINKABLE_QUERY_BLOCKED' as const;

/**
 * Thrown when a privacy-mode `ShieldRestReader` (`strictPrivacyMode: true` or
 * `allowLinkableQueries: false`, e.g. `ShieldPrivateRestReader`) refuses a single-leaf,
 * single-nullifier, or single-depositor RPC query that would leak note/account linkage
 * to the REST operator.
 */
export class ShieldLinkableQueryBlockedError extends TrueOpenError {
  readonly queryMethod: string;

  constructor(queryMethod: string) {
    super(
      'SDK_LOCAL',
      SHIELD_LINKABLE_QUERY_BLOCKED,
      `shield privacy guard: linkable RPC query ${queryMethod}() is blocked in strict privacy mode; use syncShieldMerkleTree / ShieldWalletScanner over sequential getNotes() pages instead`,
    );
    this.name = 'ShieldLinkableQueryBlockedError';
    this.queryMethod = queryMethod;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export interface ShieldRestReaderOptions {
  /** gRPC-gateway REST root, e.g. http://localhost:1317 */
  readonly baseUrl: string;
  /** Defaults to globalThis.fetch. */
  readonly fetch?: ShieldFetchLike;
  /** Overrides DEFAULT_QUERY_RETRY; pass `{ attempts: 1 }` to opt out. */
  readonly retry?: Partial<QueryRetryPolicy>;
  /**
   * Explicitly enables (`true`) or blocks (`false`) single-item linkable RPC queries
   * (`getNote`, `getMerkleProof`, `getNullifier`, `getDepositorTotal`).
   */
  readonly allowLinkableQueries?: boolean;
  /**
   * When `true` (default in `ShieldPrivateRestReader` / `createPrivateShieldReader`),
   * throws `ShieldLinkableQueryBlockedError` on `getNote`, `getMerkleProof`, `getNullifier`,
   * and `getDepositorTotal` unless `allowLinkableQueries: true` is explicitly set.
   */
  readonly strictPrivacyMode?: boolean;
}

const CIRCUIT_KINDS: readonly string[] = SHIELD_CIRCUIT_KINDS;
const CIRCUIT_STATUSES: readonly string[] = ['ACTIVE', 'WITHDRAW_ONLY', 'DISABLED'];
const DECIMAL = /^(0|[1-9][0-9]*)$/;

/**
 * Read-only client for the /TrueOpen/shield/v1/* REST queries, parsed as strictly as
 * RestChainReader: required fields must be present with the right type, every 32-byte field
 * element (commitments, roots, path elements) must be a canonical BN254 Fr scalar, a Merkle path
 * has exactly 32 elements and a notes page is ascending and contiguous. Failures use the chain
 * query codes: CHAIN_QUERY_UNAVAILABLE / CHAIN_QUERY_HTTP_5xx (retriable), CHAIN_QUERY_NOT_FOUND,
 * CHAIN_QUERY_MALFORMED.
 *
 * Privacy: the REST operator sees every query. Reads keyed by one leaf or one note
 * (`getNote`, `getMerkleProof`), by a nullifier (`getNullifier`) or by an address
 * (`getDepositorTotal`) tell the operator which note or depositor you care about, and together
 * can link a deposit to its later spend -- often the same Builder that relays the spend. Build
 * spend witnesses from a local tree filled by `syncShieldMerkleTree` (append-only
 * `getNotes`, the same pages for every client) instead.
 */
export class ShieldRestReader {
  private readonly baseUrl: string;
  private readonly fetchFn: ShieldFetchLike;
  private readonly retry: QueryRetryPolicy;
  private readonly linkableAllowed: boolean;

  constructor(options: ShieldRestReaderOptions) {
    this.baseUrl = options.baseUrl.replace(/\/+$/, '');
    this.fetchFn = options.fetch ?? ((url, init) => globalThis.fetch(url, init));
    this.retry = { ...DEFAULT_QUERY_RETRY, ...options.retry };
    this.linkableAllowed = options.allowLinkableQueries ?? !(options.strictPrivacyMode ?? false);
  }

  get isLinkableQueriesAllowed(): boolean {
    return this.linkableAllowed;
  }

  private assertLinkableAllowed(methodName: string): void {
    if (!this.linkableAllowed) {
      throw new ShieldLinkableQueryBlockedError(methodName);
    }
  }

  private async getJson(path: string, signal?: AbortSignal): Promise<Record<string, unknown>> {
    return withQueryRetry(this.retry, () => fetchChainJson(this.fetchFn, `${this.baseUrl}${path}`, signal));
  }

  async getParams(signal?: AbortSignal): Promise<ShieldParamsView> {
    const body = await this.getJson('/TrueOpen/shield/v1/params', signal);
    const p = obj(body, 'params');
    const denoms = raw(p, 'shield_denominations');
    if (!Array.isArray(denoms)) throw malformed('field shield_denominations');
    const meta = optObj(body, 'meta');
    return {
      schemaVersion: u32Field(p, 'schema_version'),
      shieldPaused: boolField(p, 'shield_paused'),
      shieldDenominations: denoms.map((d, i) => {
        if (typeof d !== 'object' || d === null) throw malformed(`field shield_denominations[${i}]`);
        return decimalField(d as Record<string, unknown>, 'atomic_units');
      }),
      shieldRootHistoryBlocks: u64Field(p, 'shield_root_history_blocks'),
      shieldMinNoteAgeBlocks: u64Field(p, 'shield_min_note_age_blocks'),
      shieldPoolCap: amountField(p, 'shield_pool_cap'),
      shieldDepositCapPerAddress: amountField(p, 'shield_deposit_cap_per_address'),
      shieldRelayFeeMax: amountField(p, 'shield_relay_fee_max'),
      maxEncryptedMemoBytes: u32Field(p, 'max_encrypted_memo_bytes'),
      maxShieldRefundInsertsPerBlock: u32Field(p, 'max_shield_refund_inserts_per_block'),
      proofVerifyGasCost: u64Field(p, 'proof_verify_gas_cost'),
      treeInsertGasCost: u64Field(p, 'tree_insert_gas_cost'),
      ...(meta !== undefined
        ? {
            meta: {
              paramsVersion: u64Field(meta, 'params_version'),
              paramsHash: requiredHash32(meta, 'params_hash'),
              updatedHeight: u64Field(meta, 'updated_height'),
            },
          }
        : {}),
    };
  }

  async getPoolStatus(signal?: AbortSignal): Promise<ShieldPoolStatusView> {
    const body = await this.getJson('/TrueOpen/shield/v1/pool_status', signal);
    const treeDepth = u32Field(body, 'tree_depth');
    if (treeDepth !== SHIELD_MERKLE_DEPTH) throw malformed(`field tree_depth=${treeDepth}`);
    const nextLeafIndex = u64Field(body, 'next_leaf_index');
    if (nextLeafIndex > SHIELD_MAX_LEAVES) throw malformed('field next_leaf_index');
    return {
      treeDepth,
      nextLeafIndex,
      currentRoot: frField(body, 'current_root'),
      poolBalanceTotal: amountField(body, 'pool_balance_total'),
      pendingRefundCount: u64Field(body, 'pending_refund_count'),
      shieldPaused: boolField(body, 'shield_paused'),
    };
  }

  /**
   * One note leaf by index. Linkable: tells the REST operator which leaf you are interested
   * in. Prefer syncShieldMerkleTree.
   */
  async getNote(leafIndex: bigint, signal?: AbortSignal): Promise<ShieldNoteLeafView> {
    this.assertLinkableAllowed('getNote');
    const idx = leafIndexArg(leafIndex);
    const body = await this.getJson(`/TrueOpen/shield/v1/note/${idx}`, signal);
    const note = parseNoteLeaf(obj(body, 'note'), 'note');
    if (note.leafIndex !== leafIndex) throw malformed(`note.leaf_index ${note.leafIndex} for requested ${idx}`);
    return note;
  }

  /**
   * One page of note leaves at or above fromLeafIndex, ascending and contiguous. Every client
   * walks the same append-only pages, so this read does not single out a note.
   */
  async getNotes(fromLeafIndex: bigint, options?: ShieldPageOptions): Promise<ShieldNotesPageView> {
    const q = new URLSearchParams();
    q.set('from_leaf_index', leafIndexArg(fromLeafIndex, true));
    setPage(q, options);
    const body = await this.getJson(`/TrueOpen/shield/v1/notes?${q.toString()}`, options?.signal);
    const notes = listField(body, 'notes').map((n, i) => parseNoteLeaf(n, `notes[${i}]`));
    notes.forEach((n, i) => {
      if (i === 0 ? n.leafIndex < fromLeafIndex : n.leafIndex !== notes[i - 1]!.leafIndex + 1n) {
        throw malformed(`notes[${i}].leaf_index ${n.leafIndex}: page must be ascending and contiguous from ${fromLeafIndex}`);
      }
    });
    return { notes, nextPageTokenBase64: nextPageToken(body) };
  }

  /**
   * Merkle path for one leaf, against the current tree or the prefix of atLeafCount leaves.
   * Linkable: names the leaf you are about to spend to the REST operator. Prefer
   * ShieldMerkleTree.proof on a tree filled by syncShieldMerkleTree.
   */
  async getMerkleProof(
    leafIndex: bigint,
    options?: { readonly atLeafCount?: bigint; readonly signal?: AbortSignal },
  ): Promise<ShieldMerkleProofView> {
    this.assertLinkableAllowed('getMerkleProof');
    const idx = leafIndexArg(leafIndex);
    let suffix = '';
    if (options?.atLeafCount !== undefined) {
      const n = options.atLeafCount;
      if (typeof n !== 'bigint' || n <= leafIndex || n > SHIELD_MAX_LEAVES) {
        throw invalidArg(`atLeafCount must be in (leafIndex, 2^32], got ${String(n)}`);
      }
      suffix = `?at_leaf_count=${n.toString(10)}`;
    }
    const body = await this.getJson(`/TrueOpen/shield/v1/merkle_proof/${idx}${suffix}`, options?.signal);
    const got = u64Field(body, 'leaf_index');
    if (got !== leafIndex) throw malformed(`field leaf_index ${got} for requested ${idx}`);
    const leafCount = u64Field(body, 'leaf_count');
    if (leafCount <= leafIndex || leafCount > SHIELD_MAX_LEAVES) throw malformed(`field leaf_count=${leafCount}`);
    if (options?.atLeafCount !== undefined && leafCount !== options.atLeafCount) {
      throw malformed(`field leaf_count ${leafCount} for requested at_leaf_count ${options.atLeafCount}`);
    }
    const path = raw(body, 'path_elements');
    if (!Array.isArray(path) || path.length !== SHIELD_MERKLE_DEPTH) {
      throw malformed(`field path_elements (expected ${SHIELD_MERKLE_DEPTH} elements)`);
    }
    return {
      leafIndex: got,
      noteCommitment: frField(body, 'note_commitment', true),
      root: frField(body, 'root'),
      rootHeight: u64Field(body, 'root_height'),
      pathElements: path.map((p, i) => frValue(p, `path_elements[${i}]`)),
      leafCount,
    };
  }

  /**
   * Spend status of a nullifier (Hash32 text). Linkable: asking about your own nullifier ties it
   * to you, and with a leaf-keyed read ties the spend to the deposit.
   */
  async getNullifier(nullifierHex: string, signal?: AbortSignal): Promise<ShieldNullifierView> {
    this.assertLinkableAllowed('getNullifier');
    canonicalFrArg('nullifier', nullifierHex);
    const body = await this.getJson(`/TrueOpen/shield/v1/nullifier/${nullifierHex}`, signal);
    return { spent: boolField(body, 'spent'), spentHeight: u64Field(body, 'spent_height') };
  }

  /** Root-window status of a Merkle root (Hash32 text). */
  async getRootHistory(rootHex: string, signal?: AbortSignal): Promise<ShieldRootHistoryView> {
    canonicalFrArg('root', rootHex);
    const body = await this.getJson(`/TrueOpen/shield/v1/root/${rootHex}`, signal);
    return {
      known: boolField(body, 'known'),
      height: u64Field(body, 'height'),
      leafCount: u64Field(body, 'leaf_count'),
      spendable: boolField(body, 'spendable'),
    };
  }

  /** Cumulative deposits of one address. Linkable: names the depositor you care about. */
  async getDepositorTotal(depositorAddress: string, signal?: AbortSignal): Promise<string> {
    this.assertLinkableAllowed('getDepositorTotal');
    canonicalAccountAddressBytes('depositor_address', depositorAddress);
    const body = await this.getJson(`/TrueOpen/shield/v1/depositor/${encodeURIComponent(depositorAddress)}`, signal);
    return amountField(body, 'total_deposited');
  }

  /** One registered circuit (input/output counts, status, verifying key) by circuit_version. */
  async getCircuit(circuitVersion: number, signal?: AbortSignal): Promise<ShieldCircuitView> {
    const version = parseCircuitVersion(circuitVersion);
    const body = await this.getJson(`/TrueOpen/shield/v1/circuit/${version}`, signal);
    const circuit = parseCircuit(obj(body, 'circuit'), 'circuit');
    if (circuit.circuitVersion !== version) throw malformed(`circuit.circuit_version ${circuit.circuitVersion} for requested ${version}`);
    return circuit;
  }

  /** One page of registered circuits in ascending circuit_version order. */
  async getCircuits(options?: ShieldPageOptions): Promise<ShieldCircuitsPageView> {
    const q = new URLSearchParams();
    setPage(q, options);
    const qs = q.toString();
    const body = await this.getJson(`/TrueOpen/shield/v1/circuits${qs === '' ? '' : `?${qs}`}`, options?.signal);
    return {
      circuits: listField(body, 'circuits').map((c, i) => parseCircuit(c, `circuits[${i}]`)),
      nextPageTokenBase64: nextPageToken(body),
    };
  }
}

export type ShieldPrivateRestReaderOptions = Omit<
  ShieldRestReaderOptions,
  'strictPrivacyMode' | 'allowLinkableQueries'
>;

/**
 * Privacy-hardened `ShieldRestReader` preset (`strictPrivacyMode: true`, `allowLinkableQueries: false`)
 * that blocks linkable single-leaf / single-nullifier / single-depositor RPC queries by construction.
 */
export class ShieldPrivateRestReader extends ShieldRestReader {
  constructor(options: ShieldPrivateRestReaderOptions) {
    super({
      ...options,
      strictPrivacyMode: true,
      allowLinkableQueries: false,
    });
  }
}

/** Creates a `ShieldPrivateRestReader` with linkable single-item queries blocked by construction. */
export function createPrivateShieldReader(
  options: ShieldPrivateRestReaderOptions,
): ShieldPrivateRestReader {
  return new ShieldPrivateRestReader(options);
}

/**
 * Appends every note leaf the chain has inserted past `tree.leafCount` to `tree`, paging
 * Query.Notes from that index. This is the private witness source: the pages are the same for
 * every client, so the REST operator does not learn which note you own, and proofs come from
 * `tree.proof(leafIndex, atLeafCount?)` locally.
 *
 * The leaves must continue the tree exactly (first leaf_index == tree.leafCount, then
 * contiguous) or CHAIN_QUERY_MALFORMED is thrown; leaves inserted before the failure stay in
 * the tree, which remains a valid prefix. Compare the returned root with
 * `getPoolStatus().currentRoot` (or `getRootHistory`) to confirm the sync.
 */
export async function syncShieldMerkleTree(
  reader: Pick<ShieldRestReader, 'getNotes'>,
  tree: ShieldMerkleTree,
  options?: { readonly limit?: number; readonly signal?: AbortSignal },
): Promise<{ readonly inserted: number; readonly leafCount: bigint; readonly root: Uint8Array }> {
  // Advance from_leaf_index directly instead of passing page_token across requests:
  // QueryPageRequestV1 page tokens are bound to a single query height, so long syncs
  // across block boundaries would fail if they relied on page_token continuation.
  let inserted = 0;
  for (;;) {
    const page = await reader.getNotes(tree.leafCount, {
      ...(options?.limit !== undefined ? { limit: options.limit } : {}),
      ...(options?.signal !== undefined ? { signal: options.signal } : {}),
    });
    for (const note of page.notes) {
      if (note.leafIndex !== tree.leafCount) {
        throw malformed(`notes leaf_index ${note.leafIndex} where ${tree.leafCount} was expected`);
      }
      tree.insert(strictHash32('note_commitment', note.noteCommitment));
      inserted++;
    }
    if (page.nextPageTokenBase64 === '') break;
    if (page.notes.length === 0) throw malformed('notes page with no notes but a next_page_token');
  }
  return { inserted, leafCount: tree.leafCount, root: tree.root };
}

export const SHIELD_REFUND_NOTE_INSERTED_EVENT_TYPE =
  'shield.v1.EventShieldRefundNoteInserted' as const;

export interface ShieldRefundNoteInsertedEventView {
  readonly leafIndex: bigint;
  readonly amount: bigint;
  readonly sessionId?: string;
  readonly payoutSeq?: bigint;
  readonly noteCommitment?: string;
}

/**
 * Block-level event reader returning all `shield.v1.EventShieldRefundNoteInserted` events emitted
 * at `height` (typically via CometBFT `/block_results?height=<height>`).
 *
 * Privacy note (`R3-SDK-06`): because session refund insertions are sparse across blocks, querying
 * `/block_results` selectively only for heights containing an owned refund memo can reveal those
 * candidate refund heights (and any lone `session_id` in that block) to the RPC operator. CLI
 * `shield sync` therefore keeps RPC refund-event discovery disabled by default unless
 * `--discover-refund-events` is explicitly passed (or a trusted local RPC node is used).
 */
export type ShieldRefundEventSource = (
  height: bigint,
  signal?: AbortSignal,
) => Promise<readonly ShieldRefundNoteInsertedEventView[]>;

const KNOWN_REFUND_EVENT_ATTR_KEYS = new Set([
  'session_id',
  'payout_seq',
  'amount',
  'leaf_index',
  'note_commitment',
  'new_root',
  'mode',
  'msg_index',
]);

function decodeAbciAttrText(rawText: string, isKey: boolean): string {
  if (isKey && KNOWN_REFUND_EVENT_ATTR_KEYS.has(rawText)) {
    return rawText;
  }
  // Plain JSON / numeric / hex attribute values start with quotes, braces, digits, or 0x.
  if (
    !isKey &&
    (rawText.startsWith('"') ||
      rawText.startsWith('{') ||
      rawText.startsWith('0x') ||
      DECIMAL.test(rawText))
  ) {
    return rawText;
  }
  if (/^[A-Za-z0-9+/]+={0,2}$/.test(rawText) && rawText.length % 4 === 0) {
    try {
      const decoded = new TextDecoder('utf-8', { fatal: true }).decode(base64ToBytes(rawText));
      if (!isKey || KNOWN_REFUND_EVENT_ATTR_KEYS.has(decoded)) {
        return decoded;
      }
    } catch {
      // Fall through to raw string.
    }
  }
  return rawText;
}

function stripTypedEventJsonString(val: string): string {
  const trimmed = val.trim();
  if (trimmed.startsWith('"') && trimmed.endsWith('"')) {
    try {
      const parsed = JSON.parse(trimmed);
      if (typeof parsed === 'string') return parsed;
    } catch {
      return trimmed.slice(1, -1);
    }
  }
  return trimmed;
}

function parseTypedEventAmount(rawVal: string): bigint | undefined {
  const trimmed = rawVal.trim();
  if (DECIMAL.test(trimmed)) {
    return BigInt(trimmed);
  }
  try {
    const parsed = JSON.parse(trimmed) as unknown;
    if (typeof parsed === 'string' && DECIMAL.test(parsed)) {
      return BigInt(parsed);
    }
    if (typeof parsed === 'object' && parsed !== null) {
      const rec = parsed as Record<string, unknown>;
      const atomic = rec['atomic_units'] ?? rec['atomicUnits'];
      if (typeof atomic === 'string' && DECIMAL.test(atomic)) {
        return BigInt(atomic);
      }
    }
  } catch {
    // Ignore malformed attribute value.
  }
  return undefined;
}

function parseSingleRefundEvent(ev: Record<string, unknown>): ShieldRefundNoteInsertedEventView | null {
  if (ev['type'] !== SHIELD_REFUND_NOTE_INSERTED_EVENT_TYPE) return null;
  const attrs = ev['attributes'];
  if (!Array.isArray(attrs)) return null;

  let leafIndex: bigint | undefined;
  let amount: bigint | undefined;
  let sessionId: string | undefined;
  let payoutSeq: bigint | undefined;
  let noteCommitment: string | undefined;

  for (const attr of attrs) {
    if (typeof attr !== 'object' || attr === null) continue;
    const rec = attr as Record<string, unknown>;
    if (typeof rec['key'] !== 'string' || typeof rec['value'] !== 'string') continue;
    const key = decodeAbciAttrText(rec['key'], true);
    const val = decodeAbciAttrText(rec['value'], false);
    if (key === 'leaf_index') {
      const s = stripTypedEventJsonString(val);
      if (DECIMAL.test(s)) leafIndex = BigInt(s);
    } else if (key === 'payout_seq') {
      const s = stripTypedEventJsonString(val);
      if (DECIMAL.test(s)) payoutSeq = BigInt(s);
    } else if (key === 'amount') {
      amount = parseTypedEventAmount(val);
    } else if (key === 'session_id') {
      const s = stripTypedEventJsonString(val);
      if (s !== '') {
        try {
          sessionId = restHash32(s);
        } catch {
          // Ignore non-Hash32 encoding.
        }
      }
    } else if (key === 'note_commitment') {
      const s = stripTypedEventJsonString(val);
      if (s !== '') {
        try {
          noteCommitment = restHash32(s);
        } catch {
          // Ignore non-Hash32 encoding.
        }
      }
    }
  }

  if (leafIndex === undefined || amount === undefined || amount <= 0n) {
    return null;
  }
  return {
    leafIndex,
    amount,
    ...(sessionId !== undefined ? { sessionId } : {}),
    ...(payoutSeq !== undefined ? { payoutSeq } : {}),
    ...(noteCommitment !== undefined ? { noteCommitment } : {}),
  };
}

/**
 * Extracts `shield.v1.EventShieldRefundNoteInserted` records from a CometBFT `/block_results`
 * JSON-RPC response (or Cosmos REST block tx response).
 */
export function parseShieldRefundEventsFromBlockResults(
  body: unknown,
): ShieldRefundNoteInsertedEventView[] {
  if (typeof body !== 'object' || body === null) return [];
  const rootObj = body as Record<string, unknown>;
  const resObj =
    typeof rootObj['result'] === 'object' && rootObj['result'] !== null
      ? (rootObj['result'] as Record<string, unknown>)
      : rootObj;

  const eventLists: unknown[] = [];
  for (const key of ['finalize_block_events', 'end_block_events', 'begin_block_events', 'events']) {
    if (Array.isArray(resObj[key])) {
      eventLists.push(...(resObj[key] as unknown[]));
    }
  }
  for (const listKey of ['txs_results', 'tx_responses']) {
    const txs = resObj[listKey];
    if (Array.isArray(txs)) {
      for (const tx of txs) {
        if (typeof tx === 'object' && tx !== null && Array.isArray((tx as Record<string, unknown>)['events'])) {
          eventLists.push(...((tx as Record<string, unknown>)['events'] as unknown[]));
        }
      }
    }
  }

  const parsed: ShieldRefundNoteInsertedEventView[] = [];
  for (const item of eventLists) {
    if (typeof item !== 'object' || item === null) continue;
    const ev = parseSingleRefundEvent(item as Record<string, unknown>);
    if (ev !== null) parsed.push(ev);
  }
  return parsed;
}

export interface RpcShieldRefundEventSourceOptions {
  /** CometBFT RPC root URL, e.g. `http://localhost:26657`. */
  readonly rpcUrl: string;
  readonly fetch?: ShieldFetchLike;
  readonly retry?: Partial<QueryRetryPolicy>;
}

/**
 * Creates a `ShieldRefundEventSource` backed by CometBFT `GET <rpcUrl>/block_results?height=<H>`.
 */
export function createRpcShieldRefundEventSource(
  options: RpcShieldRefundEventSourceOptions,
): ShieldRefundEventSource {
  const rpcUrl = options.rpcUrl.replace(/\/+$/, '');
  const fetchFn = options.fetch ?? ((url, init) => globalThis.fetch(url, init));
  const retry = { ...DEFAULT_QUERY_RETRY, ...options.retry };
  return async (height: bigint, signal?: AbortSignal) => {
    if (typeof height !== 'bigint' || height < 1n) {
      throw invalidArg(`block height must be a positive bigint, got ${String(height)}`);
    }
    const body = await withQueryRetry(retry, () =>
      fetchChainJson(fetchFn, `${rpcUrl}/block_results?height=${height.toString(10)}`, signal),
    );
    return parseShieldRefundEventsFromBlockResults(body);
  };
}

function invalidArg(why: string): TrueOpenError {
  return new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SHIELD_INVALID', `shielded pool: ${why}`);
}

function leafIndexArg(value: bigint, allowEnd = false): string {
  const max = allowEnd ? SHIELD_MAX_LEAVES : SHIELD_MAX_LEAVES - 1n;
  if (typeof value !== 'bigint' || value < 0n || value > max) {
    throw invalidArg(`leaf index must be a bigint in [0, 2^32), got ${String(value)}`);
  }
  return value.toString(10);
}

function canonicalFrArg(name: string, text: string): void {
  if (!isCanonicalFrBytes(strictHash32(name, text))) throw invalidArg(`${name} is >= BN254 Fr modulus`);
}

function setPage(q: URLSearchParams, options: ShieldPageOptions | undefined): void {
  if (options?.limit !== undefined) {
    if (!Number.isInteger(options.limit) || options.limit < 0 || options.limit > 0xffff_ffff) {
      throw invalidArg(`page limit must be a uint32, got ${String(options.limit)}`);
    }
    q.set('page.limit', String(options.limit));
  }
  if (options?.pageTokenBase64 !== undefined && options.pageTokenBase64 !== '') {
    q.set('page.page_token', options.pageTokenBase64);
  }
}

function nextPageToken(body: Record<string, unknown>): string {
  const token = field(obj(body, 'page'), 'next_page_token');
  if (token !== '') base64Field(token, 'page.next_page_token');
  return token;
}

function listField(o: Record<string, unknown>, key: string): Record<string, unknown>[] {
  const v = raw(o, key);
  if (!Array.isArray(v)) throw malformed(`field ${key}`);
  return v.map((x, i) => {
    if (typeof x !== 'object' || x === null || Array.isArray(x)) throw malformed(`field ${key}[${i}]`);
    return x as Record<string, unknown>;
  });
}

function boolField(o: Record<string, unknown>, key: string): boolean {
  const v = raw(o, key);
  if (typeof v !== 'boolean') throw malformed(`field ${key}`);
  return v;
}

function u32Field(o: Record<string, unknown>, key: string): number {
  const v = u64Field(o, key);
  if (v > 0xffff_ffffn) throw malformed(`field ${key}=${v}`);
  return Number(v);
}

function decimalField(o: Record<string, unknown>, key: string): string {
  const v = field(o, key);
  if (!DECIMAL.test(v) || BigInt(v) > 0xffff_ffff_ffff_ffffn) throw malformed(`field ${key}`);
  return v;
}

/** shared.v1.Amount marked non-nullable: the object and its atomic_units must both be present. */
function amountField(o: Record<string, unknown>, key: string): string {
  return decimalField(obj(o, key), 'atomic_units');
}

function requiredHash32(o: Record<string, unknown>, key: string, label = key): string {
  const v = hash32Field(o, key);
  if (v === '') throw malformed(`field ${label}`);
  return v;
}

/** A 32-byte field element: Hash32 (0x hex or base64) that is a canonical BN254 Fr scalar, nonzero if asked. */
function frValue(v: unknown, label: string, nonzero = false): string {
  if (typeof v !== 'string' || v === '') throw malformed(`field ${label}`);
  let text: string;
  try {
    text = restHash32(v);
  } catch {
    throw malformed(`field ${label}`);
  }
  const bytes = strictHash32(label, text);
  if (!isCanonicalFrBytes(bytes)) throw malformed(`field ${label} (not a canonical BN254 Fr scalar)`);
  if (nonzero && isZero32(bytes)) throw malformed(`field ${label} (zero)`);
  return text;
}

function frField(o: Record<string, unknown>, key: string, nonzero = false, label = key): string {
  return frValue(raw(o, key), label, nonzero);
}

function base64Field(v: string, label: string): Uint8Array {
  try {
    return base64ToBytes(v);
  } catch {
    throw malformed(`field ${label}`);
  }
}

function parseNoteLeaf(n: Record<string, unknown>, label: string): ShieldNoteLeafView {
  const leafIndex = u64Field(n, 'leaf_index');
  if (leafIndex >= SHIELD_MAX_LEAVES) throw malformed(`field ${label}.leaf_index`);
  const memo = field(n, 'encrypted_memo');
  base64Field(memo, `${label}.encrypted_memo`);
  const prov = optObj(n, 'refund_provenance');
  let refundProvenance: ShieldRefundProvenanceView | undefined;
  if (prov !== undefined) {
    const payoutSeq = u64Field(prov, 'payout_seq');
    if (payoutSeq < 1n) throw malformed(`field ${label}.refund_provenance.payout_seq`);
    refundProvenance = { sessionId: requiredHash32(prov, 'session_id', `${label}.refund_provenance.session_id`), payoutSeq };
  }
  return {
    leafIndex,
    noteCommitment: frField(n, 'note_commitment', true, `${label}.note_commitment`),
    insertedHeight: u64Field(n, 'inserted_height'),
    encryptedMemoBase64: memo,
    ...(refundProvenance !== undefined ? { refundProvenance } : {}),
  };
}

function parseCircuit(c: Record<string, unknown>, label: string): ShieldCircuitView {
  const kind = enumField(c, 'kind', 'SHIELD_CIRCUIT_KIND_V1_');
  if (!CIRCUIT_KINDS.includes(kind)) throw malformed(`field ${label}.kind=${kind}`);
  const status = enumField(c, 'status', 'SHIELD_CIRCUIT_STATUS_V1_');
  if (!CIRCUIT_STATUSES.includes(status)) throw malformed(`field ${label}.status=${status}`);
  const proofSystem = enumField(c, 'proof_system', 'SHIELD_PROOF_SYSTEM_V1_');
  if (proofSystem === 'UNSPECIFIED' || proofSystem === '') throw malformed(`field ${label}.proof_system`);
  const circuitVersion = u32Field(c, 'circuit_version');
  if (circuitVersion === 0) throw malformed(`field ${label}.circuit_version`);
  const verifyingKey = base64Field(field(c, 'verifying_key'), `${label}.verifying_key`);
  const verifyingKeyHash = requiredHash32(c, 'verifying_key_hash', `${label}.verifying_key_hash`);
  if (!bytesEqual(sha256(verifyingKey), strictHash32(`${label}.verifying_key_hash`, verifyingKeyHash))) {
    throw malformed(`field ${label}.verifying_key_hash does not match sha256(verifying_key)`);
  }
  return {
    circuitVersion,
    kind: kind as ShieldCircuitKind,
    proofSystem,
    inputCount: u32Field(c, 'input_count'),
    outputCount: u32Field(c, 'output_count'),
    publicInputCount: u32Field(c, 'public_input_count'),
    status: status as ShieldCircuitStatus,
    verifyingKey,
    verifyingKeyHash,
    activatedHeight: u64Field(c, 'activated_height'),
  };
}
