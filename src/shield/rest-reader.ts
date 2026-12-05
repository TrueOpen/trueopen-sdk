import { TrueOpenError } from '../errors/errors';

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
  readonly noteCommitment: string;
  readonly insertedHeight: bigint;
  readonly encryptedMemoBase64: string;
  readonly refundProvenance?: ShieldRefundProvenanceView;
}

export interface ShieldNotesPageView {
  readonly notes: readonly ShieldNoteLeafView[];
  readonly nextPageTokenBase64: string;
}

export interface ShieldMerkleProofView {
  readonly leafIndex: bigint;
  readonly noteCommitment: string;
  readonly root: string;
  readonly rootHeight: bigint;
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

export interface ShieldRestReaderOptions {
  readonly restUrl: string;
  readonly fetch?: typeof globalThis.fetch;
}

/** Read-only Node REST client for /TrueOpen/shield/v1/* endpoints. */
export class ShieldRestReader {
  private readonly baseUrl: string;
  private readonly fetchFn: typeof globalThis.fetch;

  constructor(options: ShieldRestReaderOptions) {
    this.baseUrl = options.restUrl.replace(/\/+$/, '');
    this.fetchFn = options.fetch ?? globalThis.fetch.bind(globalThis);
  }

  private async getJson<T>(path: string, signal?: AbortSignal): Promise<T> {
    const res = await this.fetchFn(`${this.baseUrl}${path}`, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      ...(signal !== undefined ? { signal } : {}),
    });
    if (!res.ok) {
      const body = await res.text().catch(() => '');
      throw new TrueOpenError('CHAIN_REJECT', 'NODE_SHIELD_QUERY_FAILED', `GET ${path} failed (${res.status}): ${body}`);
    }
    return (await res.json()) as T;
  }

  async getParams(signal?: AbortSignal): Promise<ShieldParamsView> {
    const raw = await this.getJson<{ params: Record<string, unknown> }>('/TrueOpen/shield/v1/params', signal);
    const p = raw.params ?? {};
    const denoms = Array.isArray(p.shield_denominations)
      ? p.shield_denominations.map((d) => String((d as { atomic_units?: string }).atomic_units ?? '0'))
      : [];
    return {
      schemaVersion: Number(p.schema_version ?? 0),
      shieldPaused: Boolean(p.shield_paused),
      shieldDenominations: denoms,
      shieldRootHistoryBlocks: BigInt(String(p.shield_root_history_blocks ?? '0')),
      shieldMinNoteAgeBlocks: BigInt(String(p.shield_min_note_age_blocks ?? '0')),
      shieldPoolCap: String((p.shield_pool_cap as { atomic_units?: string } | undefined)?.atomic_units ?? '0'),
      shieldDepositCapPerAddress: String(
        (p.shield_deposit_cap_per_address as { atomic_units?: string } | undefined)?.atomic_units ?? '0',
      ),
      shieldRelayFeeMax: String((p.shield_relay_fee_max as { atomic_units?: string } | undefined)?.atomic_units ?? '0'),
      maxEncryptedMemoBytes: Number(p.max_encrypted_memo_bytes ?? 0),
      maxShieldRefundInsertsPerBlock: Number(p.max_shield_refund_inserts_per_block ?? 0),
      proofVerifyGasCost: BigInt(String(p.proof_verify_gas_cost ?? '0')),
      treeInsertGasCost: BigInt(String(p.tree_insert_gas_cost ?? '0')),
    };
  }

  async getPoolStatus(signal?: AbortSignal): Promise<ShieldPoolStatusView> {
    const raw = await this.getJson<Record<string, unknown>>('/TrueOpen/shield/v1/pool_status', signal);
    return {
      treeDepth: Number(raw.tree_depth ?? 32),
      nextLeafIndex: BigInt(String(raw.next_leaf_index ?? '0')),
      currentRoot: String(raw.current_root ?? ''),
      poolBalanceTotal: String((raw.pool_balance_total as { atomic_units?: string } | undefined)?.atomic_units ?? '0'),
      pendingRefundCount: BigInt(String(raw.pending_refund_count ?? '0')),
      shieldPaused: Boolean(raw.shield_paused),
    };
  }

  async getNote(leafIndex: bigint, signal?: AbortSignal): Promise<ShieldNoteLeafView> {
    const raw = await this.getJson<{ note: Record<string, unknown> }>(
      `/TrueOpen/shield/v1/note/${leafIndex.toString(10)}`,
      signal,
    );
    return parseNoteLeaf(raw.note);
  }

  async getNotes(
    fromLeafIndex: bigint,
    options?: { readonly limit?: number; readonly pageTokenBase64?: string; readonly signal?: AbortSignal },
  ): Promise<ShieldNotesPageView> {
    const q = new URLSearchParams();
    q.set('from_leaf_index', fromLeafIndex.toString(10));
    if (options?.limit !== undefined) q.set('page.limit', String(options.limit));
    if (options?.pageTokenBase64) q.set('page.page_token', options.pageTokenBase64);
    const raw = await this.getJson<{ notes?: Record<string, unknown>[]; page?: { next_page_token?: string } }>(
      `/TrueOpen/shield/v1/notes?${q.toString()}`,
      options?.signal,
    );
    return {
      notes: (raw.notes ?? []).map(parseNoteLeaf),
      nextPageTokenBase64: String(raw.page?.next_page_token ?? ''),
    };
  }

  async getMerkleProof(
    leafIndex: bigint,
    options?: { readonly atLeafCount?: bigint; readonly signal?: AbortSignal },
  ): Promise<ShieldMerkleProofView> {
    const suffix =
      options?.atLeafCount !== undefined ? `?at_leaf_count=${options.atLeafCount.toString(10)}` : '';
    const raw = await this.getJson<Record<string, unknown>>(
      `/TrueOpen/shield/v1/merkle_proof/${leafIndex.toString(10)}${suffix}`,
      options?.signal,
    );
    return {
      leafIndex: BigInt(String(raw.leaf_index ?? '0')),
      noteCommitment: String(raw.note_commitment ?? ''),
      root: String(raw.root ?? ''),
      rootHeight: BigInt(String(raw.root_height ?? '0')),
      pathElements: Array.isArray(raw.path_elements) ? raw.path_elements.map(String) : [],
      leafCount: BigInt(String(raw.leaf_count ?? '0')),
    };
  }

  async getNullifier(nullifierHex: string, signal?: AbortSignal): Promise<ShieldNullifierView> {
    const raw = await this.getJson<Record<string, unknown>>(
      `/TrueOpen/shield/v1/nullifier/${encodeURIComponent(nullifierHex)}`,
      signal,
    );
    return {
      spent: Boolean(raw.spent),
      spentHeight: BigInt(String(raw.spent_height ?? '0')),
    };
  }

  async getRootHistory(rootHex: string, signal?: AbortSignal): Promise<ShieldRootHistoryView> {
    const raw = await this.getJson<Record<string, unknown>>(
      `/TrueOpen/shield/v1/root/${encodeURIComponent(rootHex)}`,
      signal,
    );
    return {
      known: Boolean(raw.known),
      height: BigInt(String(raw.height ?? '0')),
      leafCount: BigInt(String(raw.leaf_count ?? '0')),
      spendable: Boolean(raw.spendable),
    };
  }

  async getDepositorTotal(depositorAddress: string, signal?: AbortSignal): Promise<string> {
    const raw = await this.getJson<{ total_deposited?: { atomic_units?: string } }>(
      `/TrueOpen/shield/v1/depositor/${encodeURIComponent(depositorAddress)}`,
      signal,
    );
    return String(raw.total_deposited?.atomic_units ?? '0');
  }
}

function parseNoteLeaf(raw: Record<string, unknown>): ShieldNoteLeafView {
  const prov = raw.refund_provenance as Record<string, unknown> | undefined;
  return {
    leafIndex: BigInt(String(raw.leaf_index ?? '0')),
    noteCommitment: String(raw.note_commitment ?? ''),
    insertedHeight: BigInt(String(raw.inserted_height ?? '0')),
    encryptedMemoBase64: String(raw.encrypted_memo ?? ''),
    ...(prov !== undefined
      ? {
          refundProvenance: {
            sessionId: String(prov.session_id ?? ''),
            payoutSeq: BigInt(String(prov.payout_seq ?? '0')),
          },
        }
      : {}),
  };
}
