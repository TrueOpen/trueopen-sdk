import { stringToU64, base64ToBytes, restHash32 } from '../codec/wire';
import { TrueOpenError } from '../errors/errors';
import type { FetchLike, FetchResponse, QueryRetryPolicy } from './rest-chain-reader';
import { DEFAULT_QUERY_RETRY, platformFetch, withQueryRetry } from './rest-chain-reader';
import type {
  BuilderInfo,
  BuilderSetSnapshot,
  ServiceDescriptorRef,
  ServiceEndpointV1,
  ModelState,
  ParserRefV1,
  ProfileInfo,
  ProfilePricing,
  TaskFeeRates,
  TaskGenerationLimits,
  IsolatedSessionParamsView,
  ParticipantTypeName,
  ServiceKeyBinding,
  BeaconView,
  ParameterBucketView,
  TimeoutBucketEntry,
  BuilderVrfKey,
  CandidatePoolSnapshotHeader,
  CandidatePoolSnapshotMember,
} from '../types/hub';
import { BUCKET_KIND, DEFAULT_PARAMETER_BUCKET_KEY } from '../types/hub';
import type { ProfileManifestState } from '../manifest/model-manifest';

/**
 * Hash32 field -> canonical `0x` + 64 lowercase hex (model_id / builder_set_hash / descriptor_hash
 * / etc). The decoding itself lives in codec/wire so task.v1's reader uses the same one.
 */
function hash32Hex(o: Record<string, unknown>, snakeKey: string): string {
  const v = o[snakeKey] ?? o[camelKey(snakeKey)];
  if (typeof v !== 'string') throw malformed(`field ${snakeKey}`);
  return restHash32(v);
}

/** Optional 32-byte hash field: returns an empty string when absent or when the bytes are empty. */
function hash32HexOpt(o: Record<string, unknown>, snakeKey: string): string {
  const v = o[snakeKey] ?? o[camelKey(snakeKey)];
  if (v === undefined || v === null || v === '') return '';
  return hash32Hex(o, snakeKey);
}

export interface HubReaderOptions {
  /** gRPC gateway REST root, e.g. http://localhost:1317 */
  readonly baseUrl: string;
  /** Defaults to the platform `fetch` (Node 18+, browsers); required where there is none. */
  readonly fetch?: FetchLike;
  /** Overrides DEFAULT_QUERY_RETRY; pass `{ attempts: 1 }` to opt out. */
  readonly retry?: Partial<QueryRetryPolicy>;
}

/** shared.v1 ParticipantType BUILDER, as the number a REST query parameter must carry. */
const PARTICIPANT_TYPE_BUILDER_NUMBER = 2;

/**
 * Reads hub.v1.Query (builder / service descriptors) via the node's gRPC gateway REST API.
 * uint64 values are returned as decimal strings; field names are looked up as snake_case
 * first, falling back to camelCase.
 */
export class HubReader {
  private readonly baseUrl: string;
  private readonly fetch: FetchLike;
  private readonly retry: QueryRetryPolicy;

  constructor(opts: HubReaderOptions) {
    this.baseUrl = opts.baseUrl.replace(/\/+$/, '');
    this.fetch = opts.fetch ?? platformFetch();
    this.retry = { ...DEFAULT_QUERY_RETRY, ...opts.retry };
  }

  /** Lists all registered builders (QueryBuilders). */
  async listBuilders(): Promise<BuilderInfo[]> {
    const body = await this.getJson('/TrueOpen/hub/v1/builders');
    const list = body['builders'];
    if (!Array.isArray(list)) throw malformed('builders array');
    return list.map((b) => toBuilder(asObject(b)));
  }

  /** Looks up a single builder (QueryBuilder). */
  async getBuilder(address: string): Promise<BuilderInfo> {
    const body = await this.getJson(`/TrueOpen/hub/v1/builder/${encodeURIComponent(address)}`);
    return toBuilder(asObject(body['builder']));
  }

  /**
   * Looks up a service descriptor (QueryServiceDescriptor, new route from #41).
   * Route is `service_descriptor/{participant_type}/{operator_address}` (the version
   * segment is dropped); participant_type is the enum name (default
   * PARTICIPANT_TYPE_BUILDER); the response has endpoints[] inline.
   */
  async getServiceDescriptor(
    operatorAddress: string,
    participantType = 'PARTICIPANT_TYPE_BUILDER',
  ): Promise<ServiceDescriptorRef> {
    const path = `/TrueOpen/hub/v1/service_descriptor/${encodeURIComponent(participantType)}/${encodeURIComponent(operatorAddress)}`;
    const body = await this.getJson(path);
    return toDescriptorRef(asObject(body['descriptor']));
  }

  /** Lists registered models (Models, with optional status filter: REGISTERED/ACTIVE/FROZEN/EMERGENCY_FROZEN/DELISTED). */
  async listModels(status?: string): Promise<ModelState[]> {
    const q = status !== undefined && status !== '' ? `?status=${encodeURIComponent(status)}` : '';
    const body = await this.getJson(`/TrueOpen/hub/v1/models${q}`);
    const list = body['models'];
    if (!Array.isArray(list)) throw malformed('models array');
    return list.map((m) => toModel(asObject(m)));
  }

  /**
   * Looks up a single model profile. Placing an order must read this: the pricing's
   * min_order_value and verify_ratio_bps determine the lower bound for price_bid;
   * guessing too low means nexus accepts the order and only the chain rejects it later.
   */
  async getProfile(modelId: string, profileVersion: bigint): Promise<ProfileInfo> {
    const path = `/TrueOpen/hub/v1/profile/${encodeURIComponent(modelId)}/${profileVersion.toString()}`;
    const body = await this.getJson(path);
    return toProfile(asObject(body['profile'] ?? body));
  }

  /**
   * Reads the ProfileState fields a fetched manifest is verified against: manifest_hash,
   * manifest_uri and the projection fields (ManifestSource's default reader).
   */
  async getProfileManifestState(modelId: string, profileVersion: bigint): Promise<ProfileManifestState> {
    const path = `/TrueOpen/hub/v1/profile/${encodeURIComponent(modelId)}/${profileVersion.toString()}`;
    const body = await this.getJson(path);
    return toProfileManifestState(asObject(body['profile'] ?? body));
  }


  /** Looks up the builder set snapshot effective at a given block height. */
  async getBuilderSetAtHeight(height: bigint): Promise<BuilderSetSnapshot> {
    const body = await this.getJson(`/TrueOpen/hub/v1/builder_set/by_height/${height.toString()}`);
    return toBuilderSet(asObject(body['set']));
  }

  /** Looks up the currently effective builder set (uses the latest block height to get the set id + members + set_hash in one call). */
  async getActiveBuilderSet(): Promise<BuilderSetSnapshot> {
    return this.getBuilderSetAtHeight(await this.getLatestHeight());
  }

  /**
   * The chain's business denomination (`params.phase0.business_denom`).
   *
   * The order's EIP-712 `feeDenom` must equal it: the Keeper rebuilds the digest with this
   * value, so an order signed with any other denom passes nexus and is then rejected on chain,
   * after which the task silently disappears. It is also the only denom the chain accepts for
   * tx fees. Read it, never assume it.
   */
  async getBusinessDenom(): Promise<string> {
    const denom = str(await this.getPhase0Params(), 'business_denom');
    if (denom === '') throw malformed('field business_denom (empty)');
    return denom;
  }

  private async getPhase0Params(): Promise<Record<string, unknown>> {
    const body = await this.getJson('/TrueOpen/hub/v1/params');
    return asObject(asObject(body['params'])['phase0']);
  }

  /**
   * The service key currently registered for a given participant.
   *
   * streamOutput needs this: OutputChunkV1.worker_signature is a raw64 signature over
   * the TRUEOPEN_OUTPUT_CHUNK_V1 digest made with the selected Worker's **service key**
   * (not its account key). The Worker's operator address comes from the on-chain task's
   * winner_worker (RestChainReader.queryTask); use participantType CORTEX -- the
   * Worker-side software's participant type is literally called CORTEX, there is no
   * PARTICIPANT_TYPE_WORKER value.
   */
  async getCurrentServiceKey(
    participantType: ParticipantTypeName,
    operatorAddress: string,
  ): Promise<ServiceKeyBinding> {
    const path = `/TrueOpen/hub/v1/current_service_key/${encodeURIComponent(participantType)}/${encodeURIComponent(operatorAddress)}`;
    const b = asObject((await this.getJson(path))['binding']);
    // The status field name varies by participant type (cortex_service_key_status /
    // builder_service_key_status), so look it up by suffix instead of a fixed key name.
    const statusKey = Object.keys(b).find((k) => k.endsWith('service_key_status'));
    const previousFields = ['previous_service_pubkey', 'previous_service_authorization_nonce', 'previous_retired_height'];
    const previousCount = previousFields.filter(k => b[k] !== undefined && b[k] !== null).length;
    if (previousCount !== 0 && previousCount !== 3) throw malformed('previous service key fields must have paired presence');
    return {
      ...(previousCount === 3 ? { previousServicePubKey: pubKeyBytes(b, 'previous_service_pubkey'), previousServiceAuthorizationNonce: u64opt(b, 'previous_service_authorization_nonce'), previousRetiredHeight: u64opt(b, 'previous_retired_height') } : {}),
      ...(b['revoked_height'] !== undefined && b['revoked_height'] !== null ? { revokedHeight: u64opt(b, 'revoked_height') } : {}),
      participantType: str(b, 'participant_type'),
      operatorAddress: str(b, 'operator_address'),
      serviceAddress: str(b, 'service_address'),
      servicePubKey: pubKeyBytes(b, 'service_pubkey'),
      status: statusKey === undefined ? '' : String(b[statusKey] ?? '').replace(/^SERVICE_KEY_STATUS_/, ''),
      serviceAuthorizationNonce: u64opt(b, 'service_authorization_nonce'),
    };
  }

  /**
   * The task module's generation limits. **Note this route lives under task, not hub** --
   * it's placed here because it's only needed when assembling an order, which puts it in
   * the same "on-chain facts to read before placing an order" category as this class's
   * other methods.
   *
   * These values can change via governance, so this reader never caches them:
   * validating against a stale limit -- passing locally but still getting rejected on
   * chain -- is harder to debug than just re-reading. TrueOpenClient reuses them only
   * when config.chainReadCache opts in, for at most 60 s.
   */
  async getTaskGenerationLimits(): Promise<TaskGenerationLimits> {
    const body = await this.getJson('/TrueOpen/task/v1/params');
    const g = asObject(asObject(body['params'])['generation']);
    // In REST, uint32 fields come back as bare numbers and uint64 fields as strings;
    // both forms need to be accepted.
    const num = (key: string): bigint => {
      const v = g[key];
      if (typeof v === 'number') {
        if (!Number.isSafeInteger(v) || v < 0) throw malformed(`field ${key}`);
        return BigInt(v);
      }
      if (typeof v === 'string' && /^[0-9]+$/.test(v)) return BigInt(v);
      throw malformed(`field ${key}`);
    };
    return {
      maxOutputTokens: num('max_output_tokens'),
      topKMax: num('top_k_max'),
      stopSequenceMaxItems: num('stop_sequence_max_items'),
      stopSequenceMaxBytesEach: num('stop_sequence_max_bytes_each'),
      stopSequenceMaxTotalBytes: num('stop_sequence_max_total_bytes'),
      stopTokenMaxItems: num('stop_token_max_items'),
    };
  }

  /**
   * The task module's fee rule and the fee rule 3 rates (`params.fee`). Absent fields read as 0
   * (a chain before fee rule 3); a rate above 10000 bps is malformed. Not cached, like the
   * generation limits: governance changes the rates.
   */
  async getTaskFeeRates(): Promise<TaskFeeRates> {
    const body = await this.getJson('/TrueOpen/task/v1/params');
    const fee = asObject(body['params'])['fee'];
    const f = fee === undefined || fee === null ? {} : asObject(fee);
    const num = (key: string, max?: bigint): bigint => {
      const v = f[key];
      if (v === undefined || v === null) return 0n;
      let n: bigint;
      if (typeof v === 'number' && Number.isSafeInteger(v) && v >= 0) n = BigInt(v);
      else if (typeof v === 'string' && /^(0|[1-9][0-9]*)$/.test(v)) n = BigInt(v);
      else throw malformed(`field fee.${key}`);
      if (max !== undefined && n > max) throw malformed(`field fee.${key} (${n} > ${max})`);
      return n;
    };
    return {
      feeRuleVersion: num('fee_rule_version'),
      routingFeeBps: num('routing_fee_bps', 10_000n),
      modelRevenueBps: num('model_revenue_bps', 10_000n),
    };
  }

  /**
   * The task module's `params.session.max_session_key_blocks`: the furthest a session key's
   * expiry may lie beyond the current height. Absent or 0 means the chain does not support
   * session keys.
   */
  async getMaxSessionKeyBlocks(): Promise<bigint> {
    const body = await this.getJson('/TrueOpen/task/v1/params');
    return u64opt(asObject(asObject(body['params'])['session']), 'max_session_key_blocks');
  }

  /**
   * Isolated session governance parameters (`params.isolated_session`).
   * Absent on schema_version 1 chains and returned as disabled with zero reserve.
   */
  async getIsolatedSessionParams(): Promise<IsolatedSessionParamsView> {
    const body = await this.getJson('/TrueOpen/task/v1/params');
    const params = asObject(body['params']);
    const sessionMinPrefund = amountUnits(params['session'], 'session_min_prefund', 'session.session_min_prefund');
    const rawIso = params['isolated_session'];
    if (rawIso === undefined || rawIso === null) {
      return { enabled: false, funderTypes: [], adminReserve: '0', sessionMinPrefund };
    }
    const iso = asObject(rawIso);
    const enabledRaw = iso['isolated_session_enabled'];
    if (enabledRaw !== undefined && typeof enabledRaw !== 'boolean') {
      throw malformed('field isolated_session.isolated_session_enabled');
    }
    const enabled = enabledRaw === true;
    const rawTypes = iso['isolated_session_funder_types'];
    const funderTypes: ('ACCOUNT' | 'SHIELD_POOL')[] = [];
    if (rawTypes !== undefined && rawTypes !== null) {
      if (!Array.isArray(rawTypes)) throw malformed('field isolated_session.isolated_session_funder_types');
      for (const entry of rawTypes) {
        const kind = entry === 'SESSION_FUNDER_KIND_V1_ACCOUNT' || entry === 'ACCOUNT' || entry === 1 ? 'ACCOUNT'
          : entry === 'SESSION_FUNDER_KIND_V1_SHIELD_POOL' || entry === 'SHIELD_POOL' || entry === 2 ? 'SHIELD_POOL'
          : undefined;
        // params.proto: entries must be distinct and nonzero.
        if (kind === undefined || funderTypes.includes(kind)) {
          throw malformed(`field isolated_session.isolated_session_funder_types entry=${String(entry)}`);
        }
        funderTypes.push(kind);
      }
    }
    const adminReserve = amountUnits(iso, 'isolated_session_admin_reserve', 'isolated_session.isolated_session_admin_reserve');
    return { enabled, funderTypes, adminReserve, sessionMinPrefund };
  }

  /** Latest block height (for choosing a session anchor and computing the order height window). */
  async getLatestHeight(): Promise<bigint> {
    const latest = await this.getJson('/cosmos/base/tendermint/v1beta1/blocks/latest');
    return u64(asObject(asObject(latest['block'])['header']), 'height');
  }

  /**
   * Looks up the beacon at a given height (QueryBeacon). Its block_hash is the only
   * session anchor the Keeper recognizes -- TaskOrderV3.session_anchor_block_hash must
   * match it byte for byte.
   */
  async getBeacon(height: bigint): Promise<BeaconView> {
    const body = await this.getJson(`/TrueOpen/hub/v1/beacon/${height.toString()}`);
    return toBeacon(asObject(body['beacon']));
  }

  /**
   * Hub params `epoch.epoch_length_blocks`: the length of an epoch in blocks. A dispatch epoch is
   * `earliest_submit_height / epoch_length_blocks`, seeded by the beacon at its first height.
   */
  async getEpochLengthBlocks(): Promise<bigint> {
    const body = await this.getJson('/TrueOpen/hub/v1/params');
    const length = u64(asObject(asObject(body['params'])['epoch']), 'epoch_length_blocks');
    if (length === 0n) throw malformed('field epoch_length_blocks (zero)');
    return length;
  }

  /**
   * A Builder's VRF key row (QueryVrfKey with participant type BUILDER). The participant type
   * is a query parameter here, and the node's REST gateway takes it as the enum NUMBER: the
   * enum name is refused with HTTP 400, and so is a request without it. A Builder without a
   * registered key is CHAIN_QUERY_NOT_FOUND.
   */
  async getBuilderVrfKey(builderAddress: string): Promise<BuilderVrfKey> {
    const path = `/TrueOpen/hub/v1/vrf_key/${encodeURIComponent(builderAddress)}?participant_type=${PARTICIPANT_TYPE_BUILDER_NUMBER}`;
    const b = await this.getJson(path);
    const present = (key: string): boolean => {
      const v = b[key] ?? b[camelKey(key)];
      return v !== undefined && v !== null && v !== '';
    };
    const pendingKey = present('pending_vrf_pubkey');
    if (pendingKey !== present('pending_from_epoch')) throw malformed('pending vrf key fields must have paired presence');
    return {
      activeVrfPubKey: present('active_vrf_pubkey') ? vrfPubKeyBytes(b, 'active_vrf_pubkey') : new Uint8Array(),
      activeFromEpoch: u64opt(b, 'active_from_epoch'),
      ...(pendingKey ? { pendingVrfPubKey: vrfPubKeyBytes(b, 'pending_vrf_pubkey'), pendingFromEpoch: u64(b, 'pending_from_epoch') } : {}),
      vrfAuthorizationNonce: u64opt(b, 'vrf_authorization_nonce'),
    };
  }

  /** The header of a candidate pool snapshot (QueryCandidatePoolSnapshot); `snapshotId` is Hash32 text. */
  async getCandidatePoolSnapshot(snapshotId: string): Promise<CandidatePoolSnapshotHeader> {
    const body = await this.getJson(`/TrueOpen/hub/v1/candidate_pool/snapshot/${encodeURIComponent(restHash32(snapshotId))}`);
    const o = asObject(body['snapshot']);
    return { snapshotId: hash32Hex(o, 'snapshot_id'), epoch: u64opt(o, 'epoch'), status: strOpt(o, 'status') };
  }

  /**
   * One operator's membership in a candidate pool snapshot, with the weight frozen for the given
   * model profile (QueryCandidatePoolSnapshotMember). Note the route prefix `trueopenhub`: it is
   * not under `hub` like the other candidate pool routes. An operator outside the snapshot is
   * returned as `inPool: false`.
   */
  async getCandidatePoolSnapshotMember(
    snapshotId: string,
    operatorAddress: string,
    modelId: string,
    profileVersion: bigint,
  ): Promise<CandidatePoolSnapshotMember> {
    const path =
      `/TrueOpen/trueopenhub/v1/candidate_pool/${encodeURIComponent(restHash32(snapshotId))}/member_by_operator/${encodeURIComponent(operatorAddress)}` +
      `?model_id=${encodeURIComponent(restHash32(modelId))}&profile_version=${profileVersion.toString()}`;
    const o = asObject((await this.getJson(path))['member']);
    return {
      inPool: (o['in_pool'] ?? o['inPool']) === true,
      slot: Number(u32(o, 'slot')),
      slotVersion: u64opt(o, 'slot_version'),
      candidateWeight: u64opt(o, 'candidate_weight'),
      weightInputsPresent: typeof (o['weight_inputs'] ?? o['weightInputs']) === 'object' && (o['weight_inputs'] ?? o['weightInputs']) !== null,
    };
  }

  /**
   * Looks up the currently effective version of the timeout parameter bucket
   * (QueryTimeoutBucket). The timeout_bucket_version signed into the order must equal
   * currentVersion, or the Keeper reports "signed parameter bucket version is not
   * effective". Wire has no reference bucket query.
   */
  async getParameterBucket(
    kind: typeof BUCKET_KIND[keyof typeof BUCKET_KIND],
    bucketKey = DEFAULT_PARAMETER_BUCKET_KEY,
  ): Promise<ParameterBucketView> {
    if (kind !== BUCKET_KIND.TIMEOUT) throw malformed(`request: unsupported bucket kind ${String(kind)}`);
    const body = await this.getJson(`/TrueOpen/hub/v1/timeout_bucket/${encodeURIComponent(bucketKey)}`);
    const bucket = asObject(body['bucket']);
    return {
      bucketKind: str(bucket, 'bucket_kind'),
      bucketKey: str(bucket, 'bucket_key'),
      version: u64(bucket, 'version'),
      // current_version is at the top level of the response, not inside bucket.
      currentVersion: u64(body, 'current_version'),
      effectiveHeight: u64opt(bucket, 'effective_height'),
      timeoutEntries: timeoutEntries(bucket),
    };
  }

  private async getJson(path: string): Promise<Record<string, unknown>> {
    return withQueryRetry(this.retry, () => this.getJsonOnce(path));
  }

  private async getJsonOnce(path: string): Promise<Record<string, unknown>> {
    const url = `${this.baseUrl}${path}`;
    let res: FetchResponse;
    try {
      res = await this.fetch(url);
    } catch (e) {
      throw new TrueOpenError('CHAIN_REJECT', 'CHAIN_QUERY_UNAVAILABLE', `hub query failed: ${url}`, {
        retriable: true,
        cause: e,
      });
    }
    if (!res.ok) {
      const notFound = res.status === 404;
      throw new TrueOpenError(
        'CHAIN_REJECT',
        notFound ? 'CHAIN_QUERY_NOT_FOUND' : `CHAIN_QUERY_HTTP_${res.status}`,
        `hub query ${url} -> HTTP ${res.status}`,
        { retriable: res.status >= 500 },
      );
    }
    let body: unknown;
    try {
      body = await res.json();
    } catch (e) {
      // The headers arrived and the body did not: a connection dropped mid-body
      // fails here rather than at fetch(), so it is the same transient fault one
      // step later and is classified the same way.
      throw new TrueOpenError('CHAIN_REJECT', 'CHAIN_QUERY_UNAVAILABLE', `hub query body failed: ${url}`, {
        retriable: true,
        cause: e,
      });
    }
    if (typeof body !== 'object' || body === null) throw malformed('response object');
    return body as Record<string, unknown>;
  }
}

function toBuilder(o: Record<string, unknown>): BuilderInfo {
  return {
    address: str(o, 'address'),
    status: str(o, 'status'),
    enrolledHeight: u64(o, 'enrolled_height'),
    lastActiveHeight: u64(o, 'last_active_height'),
    capabilityScore: u64(o, 'capability_score'),
    jailUntilHeight: u64(o, 'jail_until_height'),
    currentServiceKeyVersion: u64opt(o, 'current_service_key_version'),
    currentDescriptorVersion: u64(o, 'current_descriptor_version'),
    activeTerm: u64(o, 'active_term'),
  };
}

function toBuilderSet(o: Record<string, unknown>): BuilderSetSnapshot {
  const rawBuilders = o['active_builders'] ?? o['activeBuilders'];
  const builders = Array.isArray(rawBuilders)
    ? rawBuilders.filter((x): x is string => typeof x === 'string').join(',')
    : '';
  if (builders === '') throw malformed('active_builders array');
  const builderSetId = strOpt(o, 'builder_set_id');
  // This is signed directly into TaskOrderV3; signing the wrong value produces a
  // different task_hash, so it's better to throw here than fall back to a guessed value.
  if (builderSetId === '') throw malformed('builder_set_id');
  return {
    builderSetId,
    builderSetVersion: u64opt(o, 'builder_set_version'),
    effectiveHeight: u64opt(o, 'effective_height'),
    builders,
    // builder_set_hash -> `0x` + 64 lowercase hex (nexus's selection algorithm uses hex strings;
    // both the 0x form and base64 are accepted).
    setHash: hash32Hex(o, 'builder_set_hash'),
  };
}

function toBeacon(o: Record<string, unknown>): BeaconView {
  return {
    height: u64(o, 'height'),
    blockHash: hash32Hex(o, 'block_hash'),
    randomnessHex: strOpt(o, 'randomness_hex'),
    sourceTag: strOpt(o, 'source_tag'),
    verified: o['verified'] === true,
  };
}

function toDescriptorRef(o: Record<string, unknown>): ServiceDescriptorRef {
  const rawEps = o['endpoints'];
  const endpoints: ServiceEndpointV1[] = Array.isArray(rawEps)
    ? rawEps.map((e) => {
        const eo = asObject(e);
        return {
          endpointKind: str(eo, 'endpoint_kind'),
          uri: str(eo, 'uri'),
          protocolVersion: strOpt(eo, 'protocol_version'),
          tlsPubkeyHash: hash32HexOpt(eo, 'tls_pubkey_hash'),
        };
      })
    : [];
  return {
    participantType: str(o, 'participant_type'),
    participantId: strAny(o, ['operator_address', 'participant_id']),
    descriptorVersion: u64(o, 'descriptor_version'),
    endpoints,
    descriptorHash: hash32Hex(o, 'descriptor_hash'),
    updatedHeight: u64opt(o, 'updated_height'),
  };
}

function asObject(v: unknown): Record<string, unknown> {
  if (typeof v !== 'object' || v === null) throw malformed('object');
  return v as Record<string, unknown>;
}

function camelKey(snakeKey: string): string {
  return snakeKey.replace(/_([a-z])/g, (_m, c: string) => c.toUpperCase());
}

function str(o: Record<string, unknown>, snakeKey: string): string {
  const v = o[snakeKey] ?? o[camelKey(snakeKey)];
  if (typeof v !== 'string') throw malformed(`field ${snakeKey}`);
  return v;
}

/** Returns the first string value among several candidate snake_case keys (for field-rename compatibility). */
function strAny(o: Record<string, unknown>, snakeKeys: readonly string[]): string {
  for (const k of snakeKeys) {
    const v = o[k] ?? o[camelKey(k)];
    if (typeof v === 'string') return v;
  }
  throw malformed(`field ${snakeKeys.join('|')}`);
}

function u64(o: Record<string, unknown>, snakeKey: string): bigint {
  const v = o[snakeKey] ?? o[camelKey(snakeKey)];
  if (typeof v !== 'string') throw malformed(`field ${snakeKey}`);
  return stringToU64(v);
}

/** Optional uint64 (string): returns fallback when the field is missing (gRPC gateway omits zero values / the proto field is reserved). */
function u64opt(o: Record<string, unknown>, snakeKey: string, fallback = 0n): bigint {
  const v = o[snakeKey] ?? o[camelKey(snakeKey)];
  if (v === undefined || v === null) return fallback;
  if (typeof v !== 'string') throw malformed(`field ${snakeKey}`);
  return stringToU64(v);
}

/** uint32: gRPC gateway returns this as a JSON number (numeric strings are also accepted); defaults to 0n. */
function u32(o: Record<string, unknown>, snakeKey: string): bigint {
  const v = o[snakeKey] ?? o[camelKey(snakeKey)];
  if (v === undefined || v === null) return 0n;
  if (typeof v === 'number' && Number.isInteger(v)) return BigInt(v);
  if (typeof v === 'string' && /^[0-9]+$/.test(v)) return BigInt(v);
  throw malformed(`field ${snakeKey}`);
}

/** Optional string. */
function strOpt(o: Record<string, unknown>, snakeKey: string, fallback = ''): string {
  const v = o[snakeKey] ?? o[camelKey(snakeKey)];
  return typeof v === 'string' ? v : fallback;
}

function toModel(o: Record<string, unknown>): ModelState {
  return {
    modelId: hash32Hex(o, 'model_id'),
    proposerAddress: strOpt(o, 'proposer_address'),
    status: str(o, 'status'),
    activeProfileCount: u32(o, 'active_profile_count'),
    latestProfileVersion: u32(o, 'latest_profile_version'),
    statusSource: strOpt(o, 'status_source'),
    registrationFeePaid: u64opt(o, 'registration_fee_paid'),
    createdHeight: u64opt(o, 'created_height'),
    updatedHeight: u64opt(o, 'updated_height'),
  };
}

/** nested ParserRefV1; the zero value (name='') is the "absent parser" encoding. */
function toParserRef(raw: unknown): ParserRefV1 {
  if (raw === undefined || raw === null) return { name: '', version: 0 };
  const o = asObject(raw);
  return { name: strOpt(o, 'name'), version: Number(u32(o, 'version')) };
}

/** The steps of a TIMEOUT bucket (`timeout_entries.entries`), each with both bounds present. */
function timeoutEntries(bucket: Record<string, unknown>): TimeoutBucketEntry[] {
  const wrap = bucket['timeout_entries'] ?? bucket['timeoutEntries'];
  if (wrap === undefined || wrap === null) return [];
  const entries = asObject(wrap)['entries'];
  if (entries === undefined || entries === null) return [];
  if (!Array.isArray(entries)) throw malformed('field timeout_entries.entries');
  return entries.map((e) => {
    const o = asObject(e);
    return { upperWorkUnitsInclusive: uintFlex(o, 'upper_work_units_inclusive'), timeoutBlocks: uintFlex(o, 'timeout_blocks') };
  });
}

/**
 * The atomic_units of the shared.v1.Amount at `container[key]`, canonical decimal; '0' when the
 * container, the amount or its units are absent (protojson omits zero values).
 */
function amountUnits(container: unknown, key: string, field: string): string {
  if (container === undefined || container === null) return '0';
  const amount = asObject(container)[key];
  if (amount === undefined || amount === null) return '0';
  const units = asObject(amount)['atomic_units'];
  if (units === undefined || units === null || units === '') return '0';
  if (typeof units !== 'string' || !/^(0|[1-9][0-9]*)$/.test(units)) throw malformed(`field ${field}.atomic_units`);
  return units;
}

/**
 * The registration_hash of the evidence schema's WORKER_ANCHOR_OPENING requirement
 * (verification_profile.evidence_schema.required_infer_evidence[]), Hash32 text; empty when the
 * profile sets none. For a diffusion profile it is the step checker's model id of the entry it pins.
 */
function anchorRegistrationHash(o: Record<string, unknown>): string {
  const vp = o['verification_profile'] ?? o['verificationProfile'];
  if (typeof vp !== 'object' || vp === null) return '';
  const schema = (vp as Record<string, unknown>)['evidence_schema'] ?? (vp as Record<string, unknown>)['evidenceSchema'];
  if (typeof schema !== 'object' || schema === null) return '';
  const reqs = (schema as Record<string, unknown>)['required_infer_evidence'] ?? (schema as Record<string, unknown>)['requiredInferEvidence'];
  if (!Array.isArray(reqs)) return '';
  for (const r of reqs) {
    const req = asObject(r);
    const kind = req['evidence_kind'] ?? req['evidenceKind'];
    if (kind === 'EVIDENCE_KIND_WORKER_ANCHOR_OPENING' || kind === 5) return hash32HexOpt(req, 'registration_hash');
  }
  return '';
}

function toProfile(o: Record<string, unknown>): ProfileInfo {
  const raw = o['task_types'] ?? o['taskTypes'];
  // Without the enum prefix (TEXT_GENERATION, CHAT, IMAGE_GENERATION, ...), as ProfileManifestState spells them.
  const taskTypes = Array.isArray(raw) ? raw.filter((x): x is string => typeof x === 'string').map((t) => enumName(t, 'TASK_TYPE_', 'task_types')) : [];
  return {
    modelId: hash32Hex(o, 'model_id'),
    toolCallParser: toParserRef(o['tool_call_parser'] ?? o['toolCallParser']),
    reasoningParser: toParserRef(o['reasoning_parser'] ?? o['reasoningParser']),
    profileVersion: u32(o, 'profile_version'),
    status: strOpt(o, 'status'),
    runtimeClass: strOpt(o, 'runtime_class'),
    resourceTier: u32(o, 'resource_tier'),
    requiredTopK: u32(o, 'required_top_k'),
    taskTypes,
    generationType: strOpt(o, 'generation_type'),
    pricing: toProfilePricing(o['pricing_profile'] ?? o['pricingProfile']),
    registrationHash: anchorRegistrationHash(o),
  };
}

/** uint64 or uint32 given as a JSON number or a decimal string (protojson uses both); defaults to 0n. */
function uintFlex(o: Record<string, unknown>, snakeKey: string): bigint {
  const v = o[snakeKey] ?? o[camelKey(snakeKey)];
  if (v === undefined || v === null || v === '') return 0n;
  if (typeof v === 'number' && Number.isSafeInteger(v) && v >= 0) return BigInt(v);
  if (typeof v === 'string' && /^[0-9]+$/.test(v)) return stringToU64(v);
  throw malformed(`field ${snakeKey}`);
}

/** Enum name without its type prefix: "GENERATION_TYPE_SAMPLED" -> "SAMPLED". */
function enumName(value: unknown, prefix: string, field: string): string {
  if (typeof value !== 'string') throw malformed(`field ${field}`);
  return value.startsWith(prefix) ? value.slice(prefix.length) : value;
}

function toProfileManifestState(o: Record<string, unknown>): ProfileManifestState {
  const rawTypes = o['task_types'] ?? o['taskTypes'] ?? [];
  if (!Array.isArray(rawTypes)) throw malformed('field task_types');
  const minStake = o['min_stake'] ?? o['minStake'];
  const pricing = toProfilePricing(o['pricing_profile'] ?? o['pricingProfile']);
  return {
    modelId: hash32Hex(o, 'model_id'),
    profileVersion: u32(o, 'profile_version'),
    manifestHash: hash32HexOpt(o, 'manifest_hash'),
    manifestUri: strOpt(o, 'manifest_uri'),
    previousProfileVersion: u32(o, 'previous_profile_version'),
    tokenizerHash: hash32HexOpt(o, 'tokenizer_hash'),
    schemaHash: hash32HexOpt(o, 'schema_hash'),
    runtimeClass: strOpt(o, 'runtime_class'),
    requiredTopK: u32(o, 'required_top_k'),
    taskTypes: rawTypes.map((t) => enumName(t, 'TASK_TYPE_', 'task_types')),
    generationType: enumName(o['generation_type'] ?? o['generationType'] ?? '', 'GENERATION_TYPE_', 'generation_type'),
    resourceTier: u32(o, 'resource_tier'),
    // ProfileState.min_stake is a bare uint64; tolerate a Coin-shaped value as well.
    minStake: typeof minStake === 'object' && minStake !== null ? uintFlex(minStake as Record<string, unknown>, 'amount') : uintFlex(o, 'min_stake'),
    challengeOpenWindowBlocks: uintFlex(o, 'challenge_open_window_blocks'),
    pricing: {
      initialOutputPrice: pricing.initialOutputPrice,
      minOrderValue: pricing.minOrderValue,
      verifyRatioBps: pricing.verifyRatioBps,
    },
    registrationDigest: hash32HexOpt(o, 'registration_digest'),
    proposerAddress: strOpt(o, 'proposer_address'),
    registrationHash: anchorRegistrationHash(o),
  };
}

/** service_pubkey is a base64-encoded 33-byte compressed public key in REST responses. */
function pubKeyBytes(o: Record<string, unknown>, key: string): Uint8Array {
  const v = o[key];
  if (typeof v !== 'string' || v === '') throw malformed(`field ${key}`);
  const bytes = base64ToBytes(v);
  if (bytes.length !== 33) throw malformed(`field ${key} decodes to ${bytes.length} bytes, want 33`);
  return bytes;
}

/** A VRF public key is a base64-encoded 32-byte ed25519 point in REST responses. */
function vrfPubKeyBytes(o: Record<string, unknown>, key: string): Uint8Array {
  const v = o[key] ?? o[camelKey(key)];
  if (typeof v !== 'string' || v === '') throw malformed(`field ${key}`);
  const bytes = base64ToBytes(v);
  if (bytes.length !== 32) throw malformed(`field ${key} decodes to ${bytes.length} bytes, want 32`);
  return bytes;
}

function toProfilePricing(raw: unknown): ProfilePricing {
  // Return zero values instead of throwing when pricing_profile is missing: a read-only
  // command (e.g. listing profiles) shouldn't fail because of this. The order-placement
  // path is the one that actually needs it, and it validates against minOrderValue there,
  // so a zero value there won't wrongly let an order through.
  if (raw === undefined || raw === null) return { minOrderValue: 0n, verifyRatioBps: 0n, initialOutputPrice: 0n };
  const o = asObject(raw);
  // Note these fields come back as **JSON numbers** in REST, unlike heights which are
  // strings -- calling u64opt directly on them would report malformed. protojson uses
  // numbers for uint32 and strings for uint64, and either can show up here, so accept both.
  const num = (key: string): bigint => {
    const v = o[key];
    if (v === undefined || v === null || v === '') return 0n;
    if (typeof v === 'number') {
      if (!Number.isInteger(v) || v < 0) throw malformed(`field ${key}`);
      return BigInt(v);
    }
    if (typeof v === 'string' && /^[0-9]+$/.test(v)) return BigInt(v);
    throw malformed(`field ${key}`);
  };
  return {
    minOrderValue: num('min_order_value'),
    verifyRatioBps: num('verify_ratio_bps'),
    initialOutputPrice: num('initial_output_price'),
  };
}

function malformed(what: string): TrueOpenError {
  return new TrueOpenError('CHAIN_REJECT', 'CHAIN_QUERY_MALFORMED', `hub query returned malformed ${what}`);
}
