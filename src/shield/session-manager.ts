import { createRouterTransport } from '@connectrpc/connect';
import { randomBytes } from '@noble/hashes/utils';
import { TrueOpenClient } from '../client';
import type { FacadeHubReader, TrueOpenClientConfig } from '../client';
import {
  canonicalAccountAddressBytes,
  canonicalOperatorAddressBytes,
  toAccountAddress,
} from '../codec/address';
import { canonicalHashBytes, uint64BE } from '../codec/domain-hash';
import { hash32Text, strictHash32 } from '../codec/hash32';
import { TrueOpenError } from '../errors/errors';
import { FastInferenceSession } from '../fast-session';
import type { FastBuilderStreamClient, FastInferenceSessionConfig, FastWarmupResult } from '../fast-session';
import type { OpenTaskBuilderResult } from '../client';
import { generateIsolatedOwnerKey, signIsolatedSessionOwnerProof } from '../session/isolated-session';
import type { IsolatedOwnerKeyMaterial, SignedIsolatedSessionOwnerProof } from '../session/isolated-session';
import { generateSessionKey } from '../session/registered-session-key';
import type { SessionKeyMaterial } from '../session/registered-session-key';
import { privateKeyTypedDataSigner } from '../signer/typed-data-signer';
import type { ChainClient } from '../transport/chain-client';
import { SESSION_FUNDING_TYPE_URL, encodeWithdrawSession } from '../transport/session-funding';
import type { WithdrawSessionResult } from '../transport/session-funding';
import type { SessionKeyGrant } from '../transport/task-msgs';
import type { StreamStateView } from '../types/node';
import { bytesEqual, toHex } from '../util/bytes';
import { assertProductionShieldArtifact, isAllowedDevShieldChainId } from './artifact-guard';
import {
  DEFAULT_SHIELD_DENOMINATIONS,
  assertUnlinkableWithdrawAmounts,
  assertValidShieldDenomination,
  buildCreateSessionV2Witness,
  buildWithdrawV2Witness,
  deriveRelayFeeQuantizationStep,
  normalizeShieldDenominations,
  proveShieldFast,
  witnessNullifiersBytes,
} from './groth16';
import type {
  ProveShieldFastOptions,
  ShieldFastProofResult,
  ShieldWitnessInputNote,
} from './groth16';
import { SHIELD_MEMO_NOTE_KIND, deriveShieldViewingKey, encryptShieldMemo } from './memo';
import {
  deriveNoteCommitment,
  deriveNoteSecret,
  deriveOwnerBinding,
  deriveShieldKeys,
  generateNoteRandomness,
  parseShieldAmount,
  shieldCreateSessionBindingV1,
  shieldWithdrawBindingV1,
} from './notes';
import type { ShieldKeyMaterial, ShieldMerkleTree } from './notes';
import { SHIELD_FIELD_BYTES, isZero32 } from './poseidon';
import type {
  RelayCreateShieldedSessionParams,
  RelayWithdrawShieldParams,
  ShieldRelayClient,
} from './relay-client';
import type { ShieldRestReader } from './rest-reader';
import {
  DEFAULT_MIN_ANONYMITY_SET_DELTA,
  DEFAULT_MIN_NOTE_AGE_BLOCKS,
  SHIELD_ANONYMITY_SET_INSUFFICIENT,
  SHIELD_ANONYMITY_SET_METADATA_MISSING,
  evaluateSpendPrivacy,
} from './scanner';
import type { AnonymitySetPolicy, ShieldWalletScanner, SpendPrivacyEvaluation } from './scanner';
import { SHIELD_TYPE_URL, encodeMsgDepositShield } from './shield-msgs';

/** Default V2 universal circuit version (`ShieldJoinSplitV2(32, 2, 2)`). */
export const DEFAULT_SHIELD_V2_CIRCUIT_VERSION = 5;
/** Default root-history freshness ceiling (`x/shield` root history window). */
export const DEFAULT_SHIELD_MAX_ANCHOR_AGE_BLOCKS = 100n;
/** Default delegated session-key grant lifetime in blocks. */
export const DEFAULT_SHIELD_SESSION_KEY_EXPIRY_BLOCKS = 5_000n;
/** Default minimum remaining session-key lifetime required to consume a pre-proved ticket. */
export const DEFAULT_MIN_SESSION_KEY_REMAINING_BLOCKS = 50n;
/** Default 5-minute cache TTL (ms) for dynamically fetched `x/shield` params (`R3-SDK-07`). */
export const DEFAULT_SHIELD_PARAMS_CACHE_TTL_MS = 5 * 60 * 1_000;

const ZERO32 = new Uint8Array(SHIELD_FIELD_BYTES);
const EMPTY_BYTES = new Uint8Array(0);
const SESSION_ID_DOMAIN_BYTES = new TextEncoder().encode('TRUEOPEN_SESSION_V1');
const NOOP_INGRESS_TRANSPORT = createRouterTransport(() => {});

export interface ShieldNoteSourceInputNote extends ShieldWitnessInputNote {
  /** Optional block height when this note was inserted (enables `AnonymitySetPolicy` checks on custom `noteSource`). */
  readonly insertedHeight?: bigint;
}

export interface ShieldNoteSourceSnapshot {
  /** 1 or more spendable input notes with Merkle authentication paths against `merkleRoot`. */
  readonly notes: readonly ShieldNoteSourceInputNote[];
  /** 32-byte canonical BN254 Fr Merkle root of the tree snapshot. */
  readonly merkleRoot: Uint8Array;
  /** Latest known block height when this snapshot was read. */
  readonly currentHeight: bigint;
  /** Optional total leaf count in the Merkle tree snapshot (enables peer anonymity-set delta checks on custom `noteSource`). */
  readonly treeLeafCount?: bigint;
}

export interface PrepareShieldWithdrawalOptions {
  /** Amount to withdraw back to `depositAddress` in atomic units (`'ALL'` / omitted when `sweepAll: true` sweeps selected inputs minus `relayFee`). */
  readonly withdrawAmount?: bigint | string;
  /** When `true`, performs a zero-change sweep (`withdrawAmount = sum(inputs) - relayFee`). */
  readonly sweepAll?: boolean;
  /** Relay fee in atomic units (defaults to `config.relayFee`). */
  readonly relayFee?: bigint | string;
  /** Relayer/signer address (`trueopen1...`; defaults to `config.relayerAddress`). */
  readonly signerAddress?: string;
  /** Explicit override for `AnonymitySetPolicy` (`false` disables; omitted inherits manager policy). */
  readonly anonymitySetPolicy?: AnonymitySetPolicy | false;
  /** Explicit opt-in acknowledging linkability of an unquantized or refund-note zero-change dust-sweep (`S-4`). */
  readonly allowLinkableDustSweep?: boolean;
  /** Optional explicit allowed shield denominations (overrides manager / chain `ShieldParams`). */
  readonly shieldDenominations?: readonly (bigint | string)[];
  /** Optional explicit active relay-fee quantization step (defaults to `min(shieldDenominations) / 200` = `500n`). */
  readonly relayFeeQuantizationStep?: bigint;
  readonly denominationQuantum?: bigint;
  readonly relayFeeQuantum?: bigint;
  /**
   * Reserves selected input nullifiers in `reservedNullifiersHex` during proving and until
   * `withdraw()` finishes or `releaseWithdrawalReservation()` is called (`R2-SDK-05`, default `true`).
   */
  readonly reserveNullifiers?: boolean;
  readonly onPrivacyWarning?: (warning: string) => void;
  readonly signal?: AbortSignal;
}

export interface PreparedShieldWithdrawal {
  readonly snapshotHeight: bigint;
  readonly circuitVersion: number;
  readonly merkleRoot: Uint8Array;
  readonly inputLeafIndices: readonly bigint[];
  readonly nullifiers: readonly Uint8Array[];
  readonly recipientAddress: string;
  readonly signerAddress: string;
  readonly withdrawAmount: bigint;
  readonly relayFee: bigint;
  readonly changeNote: PreparedShieldedChangeNote;
  readonly proofResult: ShieldFastProofResult;
  readonly relayParams: RelayWithdrawShieldParams;
  readonly privacyWarning?: string;
}

export interface ShieldedWithdrawOutcome {
  readonly txHash?: string | Uint8Array;
  readonly changeLeafIndex?: bigint;
  readonly newRoot?: Uint8Array;
  readonly confirmedHeight?: bigint;
}

export interface PreparedShieldedChangeNote {
  readonly amount: bigint;
  readonly rho: Uint8Array;
  readonly noteSecret: Uint8Array;
  readonly ownerBinding: Uint8Array;
  readonly commitment: Uint8Array;
  readonly encryptedMemo: Uint8Array;
}

export interface PreparedShieldedRefundTarget {
  readonly rho: Uint8Array;
  readonly noteSecret: Uint8Array;
  readonly ownerBinding: Uint8Array;
  readonly encryptedMemo: Uint8Array;
}

export interface PreparedShieldedSessionTicket {
  readonly ticketId: string;
  readonly createdAtMs: number;
  readonly snapshotHeight: bigint;
  readonly circuitVersion: number;
  readonly merkleRoot: Uint8Array;
  readonly merkleRootHex: string;
  /** Unlinkable one-time isolated session owner keypair. */
  readonly ownerKey: IsolatedOwnerKeyMaterial;
  readonly ownerProof: SignedIsolatedSessionOwnerProof;
  /** Deterministic session ID derived from `(ownerKey.addressBytes, nonce = 0)`. */
  readonly expectedSessionId: string;
  /** Delegated one-time session key registered in the same `MsgCreateShieldedSession`. */
  readonly sessionKey: SessionKeyMaterial;
  readonly sessionKeyGrant: SessionKeyGrant;
  /** Spent input note leaf indices (real notes only). */
  readonly inputLeafIndices: readonly bigint[];
  /** Canonical 32-byte nullifiers (`[nf0, nf1]`, including any synthesized slot-1 dummy nullifier). */
  readonly nullifiers: readonly Uint8Array[];
  readonly initialDeposit: bigint;
  readonly adminReserve: bigint;
  readonly relayFee: bigint;
  readonly relayerAddress: string;
  readonly initialBuilder: string;
  readonly changeNote: PreparedShieldedChangeNote;
  readonly refundTarget: PreparedShieldedRefundTarget;
  readonly proofResult: ShieldFastProofResult;
  /** Fully assembled `RelayCreateShieldedSessionParams` ready for immediate 0ms submission. */
  readonly relayParams: RelayCreateShieldedSessionParams;
}

export interface ShieldedRelayOutcome {
  /** Confirmed or deterministic 32-byte session ID (`0x` + 64 hex or 32-byte `Uint8Array`). */
  readonly sessionId?: string | Uint8Array;
  readonly txHash?: string | Uint8Array;
  readonly changeLeafIndex?: bigint;
  readonly newRoot?: Uint8Array;
  readonly confirmedHeight?: bigint;
}

export interface CloseAndReshieldOptions {
  /**
   * Estimated Cosmos tx fee in atomic units consumed by `MsgWithdrawSession(close=true)`
   * (and optional reshield deposit), deducted from `ticket.adminReserve` to compute
   * `unusedAdminReserve` (default `0n`).
   */
  readonly estimatedCloseFee?: bigint | string;
  /**
   * Optional explicit amount of unused `admin_reserve` to re-deposit into `x/shield` as an
   * unlinkable self-encrypted deposit note from the one-time `ownerKey.address`. When omitted,
   * uses `unusedAdminReserve` if `>= minReshieldAmount` (when `minReshieldAmount` is set and `> 0n`).
   */
  readonly reshieldAmount?: bigint | string;
  /** Minimum shield denomination required to attach a `MsgDepositShield` reshield note (default `100_000n`). */
  readonly minReshieldAmount?: bigint;
  /** Optional chain writer bound to the one-time `ownerKey` to execute `withdrawSession({ close: true })` immediately. */
  readonly ownerChainClient?: Pick<ChainClient, 'withdrawSession'>;
}

export interface PreparedReshieldDeposit {
  readonly amount: bigint;
  readonly depositorAddress: string;
  readonly rho: Uint8Array;
  readonly noteSecretCommitment: Uint8Array;
  readonly ownerBinding: Uint8Array;
  readonly expectedNoteCommitment: Uint8Array;
  readonly encryptedMemo: Uint8Array;
  readonly msgTypeUrl: typeof SHIELD_TYPE_URL.depositShield;
  readonly msgBytes: Uint8Array;
}

export interface CloseAndReshieldResult {
  readonly sessionId: string;
  readonly ownerAddress: string;
  readonly closeMsgTypeUrl: typeof SESSION_FUNDING_TYPE_URL.withdrawSession;
  /** Protobuf-encoded `task.v1.MsgWithdrawSession` (`action = close`) signed by `ownerAddress`. */
  readonly closeMsgBytes: Uint8Array;
  /** Session's shielded refund note target (`refundOwnerBinding` + `refundRho`) where remaining session deposit returns. */
  readonly sessionRefundTarget: PreparedShieldedRefundTarget;
  /** Unused `admin_reserve` remaining on `ownerKey.address` after `estimatedCloseFee`. */
  readonly unusedAdminReserve: bigint;
  /** Optional prepared `shield.v1.MsgDepositShield` returning unused `admin_reserve` into the shielded pool without linking to the main wallet. */
  readonly reshieldDeposit?: PreparedReshieldDeposit;
  /** Populated when `ownerChainClient` (or `config.onCloseSession`) executed the close transaction. */
  readonly closeTxResult?: WithdrawSessionResult;
}

export interface AcquiredShieldedSession {
  readonly sessionId: string;
  /** Initialized `FastInferenceSession` bound to the one-time `ownerKey` and delegated `sessionKey`. */
  readonly fastSession: FastInferenceSession;
  readonly client: TrueOpenClient;
  readonly ticket: PreparedShieldedSessionTicket;
  readonly relayOutcome: ShieldedRelayOutcome;
  /** Resolves once background Builder connection & `drawCache` warmup finishes. */
  readonly warmupPromise: Promise<FastWarmupResult | undefined>;
  readonly metrics: {
    /** Foreground Groth16 proving wait (`0` when a pre-proved background ticket was consumed!). */
    readonly foregroundProveMs: number;
    /** Background Groth16 proving duration (`ms`) that produced this ticket. */
    readonly backgroundProveMs: number;
    /** Total foreground ticket checkout + anchor check + relay confirmation latency (`ms`). */
    readonly checkoutAndRelayMs: number;
    readonly usedPreProvedTicket: boolean;
    readonly regeneratedStaleTicket: boolean;
  };
  /** Prepares (and optionally broadcasts) session closure + unused `admin_reserve` reshielding. */
  readonly closeAndReshield: (options?: CloseAndReshieldOptions) => Promise<CloseAndReshieldResult>;
}

export interface AcquireShieldedSessionOptions {
  /** When `true`, waits for `fastSession.warmup()` before returning (default `false`: warms concurrently!). */
  readonly awaitWarmup?: boolean;
  readonly signal?: AbortSignal;
}

export interface ShieldedSessionManagerConfig {
  readonly chainId: string;
  /** 32-byte canonical spend secret `sk`. */
  readonly spendSecret: Uint8Array;
  /** Depositor account address (Bech32 `trueopen1...` or 20-byte raw address) bound into input/change/refund notes. */
  readonly depositAddress: string | Uint8Array;
  /** Path or bytes of `shield_joinsplit_v2.wasm`. */
  readonly wasmFile: string | Uint8Array;
  /** Path or bytes of finalized `shield_joinsplit_v2_final.zkey` (checked against mainnet dev-artifact guard!). */
  readonly zkeyFile: string | Uint8Array;
  /** Circuit version (defaults to `5`, `ShieldJoinSplitV2`). */
  readonly circuitVersion?: number;
  /** Explicit override for the mainnet dev-artifact guard. */
  readonly allowDevArtifacts?: boolean;
  /**
   * Dual-threshold `AnonymitySetPolicy` (`minNoteAgeBlocks` + `minAnonymitySetDelta`) enforced
   * before generating session-funding or withdrawal proofs (`S-5`).
   * - Omitted (`undefined`): enforces `{ minNoteAgeBlocks: 10n, minAnonymitySetDelta: 5n }` on
   *   all production/non-devnet chain IDs, and `{ minNoteAgeBlocks: 10n, minAnonymitySetDelta: 0n }`
   *   on allowlisted localnet/devnet chain IDs;
   * - `AnonymitySetPolicy` object: enforces the specified thresholds on every chain ID;
   * - `false`: explicitly disables local anonymity-set gating.
   */
  readonly anonymitySetPolicy?: AnonymitySetPolicy | false;

  /**
   * Spendable note & Merkle root source: supply either `scanner` (`ShieldWalletScanner`) or a
   * custom `noteSource` snapshot provider.
   */
  readonly scanner?: ShieldWalletScanner;
  readonly noteSource?: () => Promise<ShieldNoteSourceSnapshot> | ShieldNoteSourceSnapshot;
  /** Optional latest height reader used for anchor freshness checks (`hub.getLatestHeight` used if omitted). */
  readonly getCurrentHeight?: () => Promise<bigint> | bigint;
  /** Optional custom anchor freshness validator (`(ticket) => boolean`). */
  readonly isAnchorFresh?: (ticket: PreparedShieldedSessionTicket) => Promise<boolean> | boolean;
  /** Max block age allowed for a pre-proved ticket's Merkle root before transparent regeneration (default `100n`). */
  readonly maxAnchorAgeBlocks?: bigint;

  /** Optional model profile (`{ modelId, profileVersion }`) pre-warmed by `FastInferenceSession`. */
  readonly modelId?: string;
  readonly profileVersion?: number;
  /** Session initial deposit in atomic units. */
  readonly depositAmount: bigint | string;
  /** Canonical `isolated_session_admin_reserve` in atomic units (read from `hub.getIsolatedSessionParams()` if omitted). */
  readonly adminReserve?: bigint | string;
  /** Relay fee in atomic units. */
  readonly relayFee: bigint | string;
  /** Relayer account address (`trueopen1...`). */
  readonly relayerAddress: string;
  /** Initial dispatching Builder operator address (`trueopen1...`; defaults to `relayerAddress`). */
  readonly initialBuilder?: string;
  /** Delegated session key grant lifetime in blocks (default `5000n`). */
  readonly sessionKeyExpiryBlocks?: bigint | number;
  /** Delegated session key spend cap in atomic units (defaults to `depositAmount`). */
  readonly sessionKeySpendCap?: bigint | string;
  /** Optional allowed shield denominations (overrides `shieldParamsReader` / default 7-tier V2 denominations). */
  readonly shieldDenominations?: readonly (bigint | string)[];
  /** Optional active relay-fee quantization step (defaults to `min(shieldDenominations) / 200` = `500n`). */
  readonly relayFeeQuantizationStep?: bigint;
  /** Optional `ShieldRestReader` (or `{ getParams }`) used to auto-load `shieldDenominations` from chain `x/shield` params (`R2-SDK-04`). */
  readonly shieldParamsReader?: Pick<ShieldRestReader, 'getParams'>;
  /** Optional `ShieldRestReader` instance; automatically serves as the default `shieldParamsReader` when `shieldParamsReader` is omitted (`R3-SDK-07`). */
  readonly restReader?: Pick<ShieldRestReader, 'getParams'>;
  /** Cache TTL in milliseconds for `shieldDenominations` fetched from `shieldParamsReader` / `restReader` (default `300_000` = 5 minutes). */
  readonly shieldParamsCacheTtlMs?: number;

  /** Number of pre-proved tickets to maintain in the background pool (default `1`). */
  readonly poolSize?: number;
  /** Run background Groth16 proving inside a Node `worker_threads` Worker (default `true`, with automatic async fallback). */
  readonly useWorkerThread?: boolean;
  /** Additional `proveShieldFast` options (e.g. `rapidsnarkBin`, `snarkjsPath`, custom `prover`). */
  readonly proverOptions?: Omit<ProveShieldFastOptions, 'chainId' | 'allowDevArtifacts'>;

  /**
   * Relayer callback (`relayCreateSession`) or `ShieldRelayClient` instance used to submit
   * `MsgCreateShieldedSession` anonymously without user gas or wallet linkage.
   */
  readonly relayCreateSession?: (
    params: RelayCreateShieldedSessionParams,
    ticket: PreparedShieldedSessionTicket,
  ) => Promise<ShieldedRelayOutcome>;
  readonly relayWithdraw?: (
    params: RelayWithdrawShieldParams,
    prepared: PreparedShieldWithdrawal,
  ) => Promise<ShieldedWithdrawOutcome>;
  readonly relayClient?: Pick<ShieldRelayClient, 'relayCreateShieldedSession'> &
    Partial<Pick<ShieldRelayClient, 'relayWithdrawShield'>>;

  /**
   * Optional factory or base `TrueOpenClientConfig` for building the `TrueOpenClient` bound to
   * each session's unlinkable one-time `ownerKey` & delegated `sessionKey`.
   */
  readonly createSessionClient?: (context: {
    readonly sessionId: string;
    readonly ticket: PreparedShieldedSessionTicket;
  }) => TrueOpenClient | Promise<TrueOpenClient>;
  readonly baseClientConfig?: Omit<TrueOpenClientConfig, 'chainId' | 'userAddress' | 'wallet'>;
  readonly hub?: FacadeHubReader;
  readonly fastSessionOptions?: Omit<
    FastInferenceSessionConfig,
    'client' | 'sessionId' | 'defaultModel' | 'initialOrderSequence' | 'initialSessionState'
  >;
  readonly builderClientFactory?: (builder: OpenTaskBuilderResult) => FastBuilderStreamClient;
  /** Optional callback executed by `closeAndReshield()` when closing a shielded session. */
  readonly onCloseSession?: (plan: Omit<CloseAndReshieldResult, 'closeTxResult'>) => Promise<WithdrawSessionResult | undefined>;
}

function invalidManager(why: string): TrueOpenError {
  return new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_SHIELD_INVALID', `ShieldedSessionManager: ${why}`);
}

/** Derives deterministic `TRUEOPEN_SESSION_V1` session ID for `(ownerAddr20, nonce)`. */
export function deriveExpectedSessionIdV1(ownerAddressBytes: Uint8Array, nonce = 0n): string {
  if (ownerAddressBytes.length !== 20) {
    throw invalidManager(`ownerAddressBytes must be 20 bytes, got ${ownerAddressBytes.length}`);
  }
  return hash32Text(canonicalHashBytes(SESSION_ID_DOMAIN_BYTES, ownerAddressBytes, uint64BE(nonce)));
}

function parsePositiveAmount(field: string, value: bigint | string): bigint {
  const str = typeof value === 'bigint' ? value.toString(10) : value;
  return BigInt(parseShieldAmount(field, str, true));
}

function parseNonNegativeAmount(field: string, value: bigint | string): bigint {
  const str = typeof value === 'bigint' ? value.toString(10) : value;
  return BigInt(parseShieldAmount(field, str, false));
}

/**
 * Production Zero-Wait Privacy UX engine (`ShieldedSessionManager`):
 *
 * Pre-computes unlinkable one-time `(ownerKey, sessionKey)` credentials and real `ShieldJoinSplitV2`
 * (`circuit_version = 5`) Groth16 `CreateShieldedSession` proofs **ahead of time in the background**
 * (via `worker_threads` with automatic in-process async fallback), so foreground `acquireSession()`
 * incurs **`0ms` Groth16 proving latency** and returns a ready-to-stream `FastInferenceSession`
 * while warming Builder connections concurrently with relay confirmation.
 */
export class ShieldedSessionManager {
  readonly chainId: string;
  readonly keys: ShieldKeyMaterial;
  readonly viewingKey: Uint8Array;
  readonly depositAddressBytes: Uint8Array;
  readonly circuitVersion: number;
  readonly poolSize: number;

  private readonly cfg: ShieldedSessionManagerConfig;
  private readonly relayerAddress: string;
  private readonly initialBuilder: string;
  private readonly initialDeposit: bigint;
  private readonly relayFee: bigint;
  private cachedAdminReserve: bigint | undefined;
  private cachedShieldDenominations:
    | { readonly values: readonly bigint[]; readonly fetchedAtMs: number; readonly isStatic: boolean }
    | undefined;

  private readonly readyTickets: PreparedShieldedSessionTicket[] = [];
  private readonly prebuiltSessions = new WeakMap<
    PreparedShieldedSessionTicket,
    { readonly client: TrueOpenClient; readonly fastSession: FastInferenceSession }
  >();
  private readonly reservedNullifiersHex = new Set<string>();
  private readonly inflightJobs = new Set<Promise<PreparedShieldedSessionTicket>>();
  private readonly pendingTreeAppends: {
    readonly leafIndex: bigint;
    readonly commitment: Uint8Array;
  }[] = [];
  private refillTimer: ReturnType<typeof setTimeout> | undefined;
  private closed = false;

  constructor(config: ShieldedSessionManagerConfig) {
    if (typeof config.chainId !== 'string' || config.chainId.trim() === '') {
      throw invalidManager('chainId must be non-empty');
    }
    if (config.scanner === undefined && config.noteSource === undefined) {
      throw invalidManager('either scanner (ShieldWalletScanner) or noteSource must be provided');
    }
    if (config.relayCreateSession === undefined && config.relayClient === undefined) {
      throw invalidManager('either relayCreateSession callback or relayClient (ShieldRelayClient) must be provided');
    }

    this.cfg = config;
    this.chainId = config.chainId;
    this.keys = deriveShieldKeys(config.spendSecret);
    this.viewingKey = deriveShieldViewingKey(config.spendSecret);
    this.depositAddressBytes =
      config.depositAddress instanceof Uint8Array
        ? config.depositAddress.length === 20
          ? new Uint8Array(config.depositAddress)
          : (() => {
              throw invalidManager(`depositAddress must be 20 bytes, got ${config.depositAddress.length}`);
            })()
        : canonicalAccountAddressBytes('deposit_address', config.depositAddress);

    this.circuitVersion = config.circuitVersion ?? DEFAULT_SHIELD_V2_CIRCUIT_VERSION;
    this.initialDeposit = parsePositiveAmount('depositAmount', config.depositAmount);
    this.relayFee = parseNonNegativeAmount('relayFee', config.relayFee);
    if (config.adminReserve !== undefined) {
      this.cachedAdminReserve = parsePositiveAmount('adminReserve', config.adminReserve);
    }

    canonicalAccountAddressBytes('relayer_address', config.relayerAddress);
    this.relayerAddress = config.relayerAddress;
    this.initialBuilder = config.initialBuilder ?? config.relayerAddress;
    canonicalOperatorAddressBytes('initial_builder', this.initialBuilder);

    const poolSize = config.poolSize ?? 1;
    if (!Number.isInteger(poolSize) || poolSize < 0) {
      throw invalidManager('poolSize must be a non-negative integer');
    }
    this.poolSize = poolSize;
  }

  /** Number of pre-proved tickets currently ready in memory for 0ms checkout. */
  get readyTicketCount(): number {
    return this.readyTickets.length;
  }

  /** Number of background Groth16 ticket jobs currently proving. */
  get inflightTicketCount(): number {
    return this.inflightJobs.size;
  }

  /**
   * Starts pre-proving 1 `PreparedShieldedSessionTicket` in the background (non-blocking when
   * `useWorkerThread !== false`), adding it to the ready ticket pool on completion.
   */
  prepareNextSessionInBackground(): Promise<PreparedShieldedSessionTicket> {
    if (this.closed) {
      return Promise.reject(invalidManager('manager is closed'));
    }
    let job!: Promise<PreparedShieldedSessionTicket>;
    job = this.proveFreshTicket(true)
      .then((ticket) => {
        if (this.closed) {
          this.releaseTicketReservation(ticket);
          return ticket;
        }
        this.readyTickets.push(ticket);
        return ticket;
      })
      .finally(() => {
        this.inflightJobs.delete(job);
      });
    this.inflightJobs.add(job);
    return job;
  }

  /**
   * Stops background ticket pool refills, releases any unconsumed pre-proved ticket reservations,
   * and waits for any in-flight background Groth16 worker jobs to settle cleanly.
   */
  async close(): Promise<void> {
    this.closed = true;
    if (this.refillTimer !== undefined) {
      clearTimeout(this.refillTimer);
      this.refillTimer = undefined;
    }
    for (const ticket of this.readyTickets.splice(0, this.readyTickets.length)) {
      this.releaseTicketReservation(ticket);
    }
    if (this.inflightJobs.size > 0) {
      await Promise.allSettled([...this.inflightJobs]);
    }
  }

  /** Fills the background pre-proved ticket pool up to `this.poolSize` (at least 1 if `poolSize === 0`). */
  async warmupPool(targetCount = Math.max(1, this.poolSize)): Promise<readonly PreparedShieldedSessionTicket[]> {
    const needed = Math.max(0, targetCount - (this.readyTickets.length + this.inflightJobs.size));
    const jobs: Promise<PreparedShieldedSessionTicket>[] = [...this.inflightJobs];
    for (let i = 0; i < needed; i++) {
      jobs.push(this.prepareNextSessionInBackground());
    }
    await Promise.all(jobs);
    return [...this.readyTickets];
  }

  private flushPendingTreeAppends(): void {
    if (this.pendingTreeAppends.length === 0 || this.cfg.scanner === undefined) {
      this.pendingTreeAppends.length = 0;
      return;
    }
    const items = this.pendingTreeAppends.splice(0, this.pendingTreeAppends.length);
    for (const item of items) {
      if (item.leafIndex === this.cfg.scanner.tree.leafCount) {
        this.cfg.scanner.tree.insert(item.commitment);
      }
    }
  }

  private maybeRefillPoolInBackground(): void {
    if (this.closed) return;
    const hasPendingTree = this.pendingTreeAppends.length > 0;
    const needed = this.poolSize - (this.readyTickets.length + this.inflightJobs.size);
    if (!hasPendingTree && needed <= 0) return;
    if (this.refillTimer !== undefined) return;
    // Defer 32-level Merkle tree hash update + next-ticket witness generation to the next macrotask
    // so foreground acquireSession() checkout + relay completes in <1ms!
    this.refillTimer = setTimeout(() => {
      this.refillTimer = undefined;
      this.flushPendingTreeAppends();
      if (this.closed) return;
      const stillNeeded = this.poolSize - (this.readyTickets.length + this.inflightJobs.size);
      for (let i = 0; i < stillNeeded; i++) {
        void this.prepareNextSessionInBackground().catch(() => undefined);
      }
    }, 0);
  }

  private releaseTicketReservation(ticket: PreparedShieldedSessionTicket): void {
    for (const nf of ticket.nullifiers) {
      this.reservedNullifiersHex.delete(toHex(nf));
    }
  }

  /**
   * Releases reserved input nullifiers for a standalone `PreparedShieldWithdrawal` if the caller
   * decides not to broadcast it (`withdraw()` automatically releases on relay failure).
   */
  releaseWithdrawalReservation(prepared: Pick<PreparedShieldWithdrawal, 'nullifiers'>): void {
    for (const nf of prepared.nullifiers) {
      this.reservedNullifiersHex.delete(toHex(nf));
    }
  }

  private async resolveProtocolDenominationPolicy(override?: {
    readonly shieldDenominations?: readonly (bigint | string)[];
    readonly relayFeeQuantizationStep?: bigint;
  }): Promise<{
    readonly shieldDenominations: readonly bigint[];
    readonly relayFeeQuantizationStep: bigint;
  }> {
    const nowMs = Date.now();
    const cacheTtlMs = this.cfg.shieldParamsCacheTtlMs ?? DEFAULT_SHIELD_PARAMS_CACHE_TTL_MS;
    const paramsReader = this.cfg.shieldParamsReader ?? this.cfg.restReader;

    let shieldDenominations: readonly bigint[];
    if (override?.shieldDenominations !== undefined) {
      shieldDenominations = normalizeShieldDenominations(override.shieldDenominations);
    } else if (this.cfg.shieldDenominations !== undefined) {
      if (this.cachedShieldDenominations === undefined || !this.cachedShieldDenominations.isStatic) {
        this.cachedShieldDenominations = {
          values: normalizeShieldDenominations(this.cfg.shieldDenominations),
          fetchedAtMs: nowMs,
          isStatic: true,
        };
      }
      shieldDenominations = this.cachedShieldDenominations.values;
    } else if (
      this.cachedShieldDenominations !== undefined &&
      (this.cachedShieldDenominations.isStatic ||
        nowMs - this.cachedShieldDenominations.fetchedAtMs <= cacheTtlMs)
    ) {
      shieldDenominations = this.cachedShieldDenominations.values;
    } else if (paramsReader !== undefined) {
      const params = await paramsReader.getParams();
      const normalized =
        params.shieldDenominations.length > 0
          ? normalizeShieldDenominations(params.shieldDenominations)
          : DEFAULT_SHIELD_DENOMINATIONS;
      this.cachedShieldDenominations = {
        values: normalized,
        fetchedAtMs: Date.now(),
        isStatic: false,
      };
      shieldDenominations = normalized;
    } else {
      shieldDenominations = DEFAULT_SHIELD_DENOMINATIONS;
    }

    const relayFeeQuantizationStep =
      override?.relayFeeQuantizationStep ??
      this.cfg.relayFeeQuantizationStep ??
      deriveRelayFeeQuantizationStep(shieldDenominations);
    return { shieldDenominations, relayFeeQuantizationStep };
  }

  private async resolveAdminReserve(): Promise<bigint> {
    if (this.cachedAdminReserve !== undefined) return this.cachedAdminReserve;
    const hub = this.cfg.hub ?? this.cfg.baseClientConfig?.hub;
    if (hub?.getIsolatedSessionParams !== undefined) {
      const iso = await hub.getIsolatedSessionParams();
      this.cachedAdminReserve = parsePositiveAmount('isolated_session_admin_reserve', iso.adminReserve);
      return this.cachedAdminReserve;
    }
    throw invalidManager('adminReserve is required when hub.getIsolatedSessionParams is unavailable');
  }

  private resolveEffectiveAnonymityPolicy(
    override?: AnonymitySetPolicy | false,
    hasExplicitHeightSource = true,
  ): AnonymitySetPolicy | undefined {
    const raw = override !== undefined ? override : this.cfg.anonymitySetPolicy;
    if (raw === false) return undefined;
    if (raw !== undefined) {
      return {
        minNoteAgeBlocks: raw.minNoteAgeBlocks ?? DEFAULT_MIN_NOTE_AGE_BLOCKS,
        minAnonymitySetDelta: raw.minAnonymitySetDelta ?? DEFAULT_MIN_ANONYMITY_SET_DELTA,
        ...(raw.baseJitterMs !== undefined ? { baseJitterMs: raw.baseJitterMs } : {}),
        ...(raw.minJitterMs !== undefined ? { minJitterMs: raw.minJitterMs } : {}),
        ...(raw.maxJitterMs !== undefined ? { maxJitterMs: raw.maxJitterMs } : {}),
        ...(raw.alwaysJitter !== undefined ? { alwaysJitter: raw.alwaysJitter } : {}),
      };
    }
    if (!isAllowedDevShieldChainId(this.chainId)) {
      return {
        minNoteAgeBlocks: DEFAULT_MIN_NOTE_AGE_BLOCKS,
        minAnonymitySetDelta: DEFAULT_MIN_ANONYMITY_SET_DELTA,
      };
    }
    if (!hasExplicitHeightSource) {
      return undefined;
    }
    return {
      minNoteAgeBlocks: DEFAULT_MIN_NOTE_AGE_BLOCKS,
      minAnonymitySetDelta: 0n,
    };
  }

  private pickCoveringNotes(
    candidates: readonly ShieldWitnessInputNote[],
    requiredTotal: bigint,
    preferMaxPair = false,
  ): readonly [ShieldWitnessInputNote] | readonly [ShieldWitnessInputNote, ShieldWitnessInputNote] | undefined {
    const sorted = [...candidates]
      .filter((n) => BigInt(n.amount) > 0n)
      .sort((a, b) => (BigInt(b.amount) > BigInt(a.amount) ? 1 : BigInt(b.amount) < BigInt(a.amount) ? -1 : 0));

    if (preferMaxPair) {
      for (let i = 0; i < sorted.length; i++) {
        for (let j = i + 1; j < sorted.length; j++) {
          const a = sorted[i]!;
          const b = sorted[j]!;
          if (!bytesEqual(a.nullifier, b.nullifier) && BigInt(a.amount) + BigInt(b.amount) >= requiredTotal) {
            return [a, b];
          }
        }
      }
    }

    const single = sorted.find((n) => BigInt(n.amount) >= requiredTotal);
    if (single !== undefined) {
      return [single];
    }
    for (let i = 0; i < sorted.length; i++) {
      for (let j = i + 1; j < sorted.length; j++) {
        const a = sorted[i]!;
        const b = sorted[j]!;
        if (!bytesEqual(a.nullifier, b.nullifier) && BigInt(a.amount) + BigInt(b.amount) >= requiredTotal) {
          return [a, b];
        }
      }
    }
    return undefined;
  }

  private async selectInputsAndSnapshot(
    requiredTotal: bigint,
    policyOverride?: AnonymitySetPolicy | false,
    preferMaxPair = false,
  ): Promise<{
    readonly selected: readonly [ShieldWitnessInputNote] | readonly [ShieldWitnessInputNote, ShieldWitnessInputNote];
    readonly merkleRoot: Uint8Array;
    readonly currentHeight: bigint;
  }> {
    this.flushPendingTreeAppends();
    let readyCandidates: readonly ShieldWitnessInputNote[];
    let allCandidates: readonly ShieldWitnessInputNote[];
    const blockedEvaluations: SpendPrivacyEvaluation[] = [];
    let merkleRoot: Uint8Array;
    let currentHeight: bigint;

    if (this.cfg.noteSource !== undefined) {
      const snap = await this.cfg.noteSource();
      const unreserved = snap.notes.filter((n) => !this.reservedNullifiersHex.has(toHex(n.nullifier)));
      allCandidates = unreserved;
      merkleRoot = new Uint8Array(snap.merkleRoot);
      currentHeight = snap.currentHeight;

      const policy = this.resolveEffectiveAnonymityPolicy(policyOverride, true);
      if (policy !== undefined) {
        const minAge = policy.minNoteAgeBlocks ?? DEFAULT_MIN_NOTE_AGE_BLOCKS;
        const minDelta = policy.minAnonymitySetDelta ?? DEFAULT_MIN_ANONYMITY_SET_DELTA;
        const hasExplicitPolicy =
          (policyOverride !== undefined && policyOverride !== false) ||
          (this.cfg.anonymitySetPolicy !== undefined && this.cfg.anonymitySetPolicy !== false);
        const requireMetadata = !isAllowedDevShieldChainId(this.chainId) || hasExplicitPolicy;

        if (requireMetadata) {
          if (minDelta > 0n && snap.treeLeafCount === undefined) {
            throw new TrueOpenError(
              'SDK_LOCAL',
              SHIELD_ANONYMITY_SET_METADATA_MISSING,
              `ShieldedSessionManager: custom noteSource snapshot is missing treeLeafCount required to enforce AnonymitySetPolicy on chain "${this.chainId}"; populate ShieldNoteSourceSnapshot.treeLeafCount or pass anonymitySetPolicy: false explicitly`,
              {
                category: 'invalid',
                details: { missingField: 'treeLeafCount', chainId: this.chainId },
              },
            );
          }
          if (minAge > 0n && snap.notes.some((n) => n.insertedHeight === undefined)) {
            throw new TrueOpenError(
              'SDK_LOCAL',
              SHIELD_ANONYMITY_SET_METADATA_MISSING,
              `ShieldedSessionManager: custom noteSource note is missing insertedHeight required to enforce AnonymitySetPolicy on chain "${this.chainId}"; populate ShieldNoteSourceInputNote.insertedHeight on every note or pass anonymitySetPolicy: false explicitly`,
              {
                category: 'invalid',
                details: { missingField: 'insertedHeight', chainId: this.chainId },
              },
            );
          }
        }

        if (
          !requireMetadata &&
          minDelta === 0n &&
          snap.treeLeafCount === undefined &&
          unreserved.every((n) => n.insertedHeight === undefined)
        ) {
          readyCandidates = unreserved;
        } else {
          const treeCount =
            snap.treeLeafCount ??
            unreserved.reduce((mx, n) => {
              const idx = BigInt(n.leafIndex) + 1n;
              return idx > mx ? idx : mx;
            }, 0n);
          readyCandidates = unreserved.filter((n) => {
            const leafIdx = BigInt(n.leafIndex);
            let ownAfter = 0n;
            for (const other of snap.notes) {
              const oIdx = BigInt(other.leafIndex);
              if (oIdx > leafIdx && oIdx < treeCount) ownAfter++;
            }
            // Fail-closed if insertedHeight is omitted (treat as inserted at currentHeight -> blockAge = 0n, never height 0n!).
            const insertedHeight = n.insertedHeight !== undefined ? n.insertedHeight : currentHeight;
            const ev = evaluateSpendPrivacy({
              ...policy,
              noteLeafIndex: leafIdx,
              noteInsertedHeight: insertedHeight,
              currentHeight,
              currentTreeLeafCount: treeCount,
              ownLeavesInsertedAfterNote: ownAfter,
            });
            if (!ev.ready) blockedEvaluations.push(ev);
            return ev.ready;
          });
        }
      } else {
        readyCandidates = unreserved;
      }
    } else {
      const scanner = this.cfg.scanner!;
      const tree: ShieldMerkleTree = scanner.tree;
      if (tree.leafCount === 0n) {
        throw invalidManager('scanner Merkle tree is empty; sync leaves before preparing a shielded session');
      }
      const hasExplicitHeightSource = this.cfg.getCurrentHeight !== undefined || this.cfg.hub !== undefined;
      const rawHeight =
        this.cfg.getCurrentHeight !== undefined
          ? await this.cfg.getCurrentHeight()
          : this.cfg.hub !== undefined
            ? await this.cfg.hub.getLatestHeight()
            : tree.leafCount;
      currentHeight = rawHeight;
      merkleRoot = tree.root;

      const allUnspent = scanner
        .getSpendableNotes()
        .filter((n) => !this.reservedNullifiersHex.has(toHex(n.nullifier)));
      allCandidates = allUnspent.map((n) => scanner.buildInputWitness(n.leafIndex));

      const policy = this.resolveEffectiveAnonymityPolicy(policyOverride, hasExplicitHeightSource);
      if (policy !== undefined) {
        const readyNotes = allUnspent.filter((n) => {
          const ev = scanner.evaluateNoteSpendPrivacy(n.leafIndex, currentHeight, policy);
          if (!ev.ready) blockedEvaluations.push(ev);
          return ev.ready;
        });
        readyCandidates = readyNotes.map((n) => scanner.buildInputWitness(n.leafIndex));
      } else {
        readyCandidates = allCandidates;
      }
    }

    const selected = this.pickCoveringNotes(readyCandidates, requiredTotal, preferMaxPair);
    if (selected !== undefined) {
      return { selected, merkleRoot, currentHeight };
    }

    if (
      blockedEvaluations.length > 0 &&
      this.pickCoveringNotes(allCandidates, requiredTotal, preferMaxPair) !== undefined
    ) {
      const reasonSet = [...new Set(blockedEvaluations.flatMap((e) => e.reasons))];
      const maxJitter = blockedEvaluations.reduce((mx, e) => Math.max(mx, e.recommendedJitterMs), 0);
      throw new TrueOpenError(
        'SDK_LOCAL',
        SHIELD_ANONYMITY_SET_INSUFFICIENT,
        `ShieldedSessionManager: spendable notes do not yet satisfy AnonymitySetPolicy (${reasonSet.join(', ')}); ` +
          `wait for block age / peer pool deposits (recommended backoff ~${maxJitter}ms) before generating proof`,
        {
          retriable: true,
          details: {
            reasons: reasonSet,
            recommendedJitterMs: maxJitter,
            evaluations: blockedEvaluations,
          },
        },
      );
    }

    throw new TrueOpenError(
      'SDK_LOCAL',
      'SHIELD_INSUFFICIENT_SPENDABLE_NOTES',
      `no 1 or 2 unreserved spendable shield notes cover required total ${requiredTotal.toString(10)}`,
    );
  }

  private async proveFreshTicket(reserveNullifiers: boolean): Promise<PreparedShieldedSessionTicket> {
    assertProductionShieldArtifact(this.cfg.zkeyFile, {
      chainId: this.chainId,
      ...(this.cfg.allowDevArtifacts !== undefined ? { allowDevArtifacts: this.cfg.allowDevArtifacts } : {}),
    });
    const adminReserve = await this.resolveAdminReserve();
    const requiredOutflow = this.initialDeposit + adminReserve + this.relayFee;
    const { selected, merkleRoot, currentHeight } = await this.selectInputsAndSnapshot(requiredOutflow);

    const reservedHexes: string[] = [];
    if (reserveNullifiers) {
      for (const n of selected) {
        const h = toHex(n.nullifier);
        this.reservedNullifiersHex.add(h);
        reservedHexes.push(h);
      }
    }

    try {
      const totalIn = selected.reduce((sum, n) => sum + BigInt(n.amount), 0n);
      const changeAmount = totalIn - requiredOutflow;

      // 1. Fresh unlinkable one-time owner key + distinct delegated session key.
      const ownerKey = generateIsolatedOwnerKey();
      let sessionKey = generateSessionKey();
      while (bytesEqual(sessionKey.address, ownerKey.addressBytes)) {
        sessionKey = generateSessionKey();
      }
      const expectedSessionId = deriveExpectedSessionIdV1(ownerKey.addressBytes, 0n);

      const expiryBlocks = BigInt(this.cfg.sessionKeyExpiryBlocks ?? DEFAULT_SHIELD_SESSION_KEY_EXPIRY_BLOCKS);
      const expiryHeight = (currentHeight > 0n ? currentHeight : 1n) + expiryBlocks;
      const rawCap = this.cfg.sessionKeySpendCap ?? this.initialDeposit;
      const spendCap = typeof rawCap === 'bigint' ? rawCap.toString(10) : parseShieldAmount('sessionKeySpendCap', rawCap, false);
      const sessionKeyGrant: SessionKeyGrant = {
        sessionKey: sessionKey.address,
        expiryHeight,
        spendCap,
      };

      // 2. Change note & session refund target commitments + 2-byte view-tag self-encrypted memos.
      let changeNote: PreparedShieldedChangeNote;
      if (changeAmount > 0n) {
        const changeRho = generateNoteRandomness();
        const changeSecret = deriveNoteSecret(this.keys.pk, changeRho);
        const changeOwnerBinding = deriveOwnerBinding(this.depositAddressBytes, changeSecret);
        const changeCommitment = deriveNoteCommitment(changeAmount, changeOwnerBinding);
        const changeEncryptedMemo = encryptShieldMemo(this.viewingKey, {
          noteKind: SHIELD_MEMO_NOTE_KIND.CHANGE,
          amount: changeAmount,
          rho: changeRho,
        });
        changeNote = {
          amount: changeAmount,
          rho: changeRho,
          noteSecret: changeSecret,
          ownerBinding: changeOwnerBinding,
          commitment: changeCommitment,
          encryptedMemo: changeEncryptedMemo,
        };
      } else {
        changeNote = {
          amount: 0n,
          rho: ZERO32,
          noteSecret: ZERO32,
          ownerBinding: ZERO32,
          commitment: ZERO32,
          encryptedMemo: EMPTY_BYTES,
        };
      }

      const refundRho = generateNoteRandomness();
      const refundSecret = deriveNoteSecret(this.keys.pk, refundRho);
      const refundOwnerBinding = deriveOwnerBinding(this.depositAddressBytes, refundSecret);
      const refundEncryptedMemo = encryptShieldMemo(this.viewingKey, {
        noteKind: SHIELD_MEMO_NOTE_KIND.REFUND,
        amount: 0n,
        rho: refundRho,
      });
      const refundTarget: PreparedShieldedRefundTarget = {
        rho: refundRho,
        noteSecret: refundSecret,
        ownerBinding: refundOwnerBinding,
        encryptedMemo: refundEncryptedMemo,
      };

      // 3. One-time owner possession proof (`TRUEOPEN_ISOLATED_SESSION_OWNER_PROOF_V1`).
      const ownerProof = signIsolatedSessionOwnerProof(ownerKey.privateKey, {
        chainId: this.chainId,
        funder: { kind: 'SHIELD_POOL' },
        refundTarget: { kind: 'SHIELD_NOTE', noteCommitment: hash32Text(refundOwnerBinding) },
        initialBuilder: this.initialBuilder,
        initialDeposit: this.initialDeposit.toString(10),
        adminReserve: adminReserve.toString(10),
        sessionKey: sessionKeyGrant,
      });

      // 4. `TRUEOPEN_SHIELD_CREATE_SESSION_BINDING_V1` & `ShieldJoinSplitV2` witness + Groth16 proof.
      const binding = shieldCreateSessionBindingV1({
        chainId: this.chainId,
        circuitVersion: this.circuitVersion,
        relayerAddress: this.relayerAddress,
        ownerPubkey: ownerKey.compressedPublicKey,
        initialBuilder: this.initialBuilder,
        sessionKey: sessionKeyGrant,
        refundOwnerBinding,
        initialDeposit: this.initialDeposit,
        adminReserve,
        relayFee: this.relayFee,
        changeCommitment: changeNote.commitment,
        ...(changeNote.encryptedMemo.length > 0 ? { changeEncryptedMemo: changeNote.encryptedMemo } : {}),
        refundEncryptedMemo,
      });

      const witness = buildCreateSessionV2Witness({
        sk: this.cfg.spendSecret,
        depositAddress: this.depositAddressBytes,
        merkleRoot,
        inputs: selected,
        initialDeposit: this.initialDeposit,
        adminReserve,
        relayFee: this.relayFee,
        changeAmount,
        changeRho: changeNote.rho,
        changeCommitment: changeNote.commitment,
        refundRho,
        refundOwnerBinding,
        bindingHashFr: binding.fr253,
      });
      const nullifiers = witnessNullifiersBytes(witness);
      if (reserveNullifiers) {
        for (const nf of nullifiers) {
          const h = toHex(nf);
          this.reservedNullifiersHex.add(h);
          reservedHexes.push(h);
        }
      }

      const proofResult = await proveShieldFast(witness, this.cfg.wasmFile, this.cfg.zkeyFile, {
        ...this.cfg.proverOptions,
        useWorkerThread: this.cfg.useWorkerThread ?? true,
        allowFallback: this.cfg.proverOptions?.allowFallback ?? true,
        chainId: this.chainId,
        ...(this.cfg.allowDevArtifacts !== undefined ? { allowDevArtifacts: this.cfg.allowDevArtifacts } : {}),
      });

      const relayParams: RelayCreateShieldedSessionParams = {
        relayerAddress: this.relayerAddress,
        circuitVersion: this.circuitVersion,
        proof: proofResult.proof,
        merkleRoot: new Uint8Array(merkleRoot),
        nullifiers,
        changeCommitment: changeNote.commitment,
        refundOwnerBinding,
        ownerPubkey: ownerKey.compressedPublicKey,
        ownerProofSignature: ownerProof.signature,
        sessionKey: sessionKeyGrant,
        initialDeposit: this.initialDeposit.toString(10),
        adminReserve: adminReserve.toString(10),
        relayFee: this.relayFee.toString(10),
        initialBuilder: this.initialBuilder,
        ...(changeNote.encryptedMemo.length > 0 ? { changeEncryptedMemo: changeNote.encryptedMemo } : {}),
        refundEncryptedMemo,
      };

      const preparedTicket: PreparedShieldedSessionTicket = {
        ticketId: `shield-ticket-${toHex(randomBytes(8))}`,
        createdAtMs: Date.now(),
        snapshotHeight: currentHeight,
        circuitVersion: this.circuitVersion,
        merkleRoot: new Uint8Array(merkleRoot),
        merkleRootHex: hash32Text(merkleRoot),
        ownerKey,
        ownerProof,
        expectedSessionId,
        sessionKey,
        sessionKeyGrant,
        inputLeafIndices: selected.map((s) => BigInt(s.leafIndex)),
        nullifiers,
        initialDeposit: this.initialDeposit,
        adminReserve,
        relayFee: this.relayFee,
        relayerAddress: this.relayerAddress,
        initialBuilder: this.initialBuilder,
        changeNote,
        refundTarget,
        proofResult,
        relayParams,
      };

      // Pre-initialize TrueOpenClient & FastInferenceSession off the foreground critical path!
      const preClient = await this.buildClientForTicket(expectedSessionId, preparedTicket);
      const preFastSession = this.buildFastSessionForTicket(expectedSessionId, preClient, preparedTicket);
      this.prebuiltSessions.set(preparedTicket, { client: preClient, fastSession: preFastSession });

      return preparedTicket;
    } catch (err) {
      for (const h of reservedHexes) {
        this.reservedNullifiersHex.delete(h);
      }
      throw err;
    }
  }

  private async isTicketAnchorFresh(ticket: PreparedShieldedSessionTicket): Promise<boolean> {
    if (this.cfg.isAnchorFresh !== undefined) {
      return await this.cfg.isAnchorFresh(ticket);
    }

    const maxAge = this.cfg.maxAnchorAgeBlocks ?? DEFAULT_SHIELD_MAX_ANCHOR_AGE_BLOCKS;
    let currentHeight: bigint | undefined;
    if (this.cfg.getCurrentHeight !== undefined) {
      currentHeight = await this.cfg.getCurrentHeight();
    }
    if (currentHeight !== undefined) {
      if (currentHeight > ticket.snapshotHeight && currentHeight - ticket.snapshotHeight > maxAge) {
        return false;
      }
      if (ticket.sessionKeyGrant.expiryHeight <= currentHeight + DEFAULT_MIN_SESSION_KEY_REMAINING_BLOCKS) {
        return false;
      }
    }
    return true;
  }

  private async buildClientForTicket(
    sessionId: string,
    ticket: PreparedShieldedSessionTicket,
  ): Promise<TrueOpenClient> {
    if (this.cfg.createSessionClient !== undefined) {
      const custom = await this.cfg.createSessionClient({ sessionId, ticket });
      if (typeof custom.registerLocalSessionKey === 'function') {
        custom.registerLocalSessionKey(
          sessionId,
          ticket.sessionKey.privateKey,
          ticket.sessionKeyGrant.expiryHeight,
          ticket.snapshotHeight,
        );
      }
      return custom;
    }

    const base = this.cfg.baseClientConfig;
    const hub = base?.hub ?? this.cfg.hub;
    const defaultSessionView: StreamStateView = {
      sessionId,
      owner: ticket.ownerKey.address,
      status: 'ACTIVE',
      boundBuilder: ticket.initialBuilder,
      balance: ticket.initialDeposit.toString(10),
      nextExpectedSequence: 0n,
      lastActiveHeight: ticket.snapshotHeight,
      openPendingCount: 0n,
      sessionKey: ticket.sessionKey.address,
      sessionKeyExpiryHeight: ticket.sessionKeyGrant.expiryHeight,
      sessionKeySpendCap: ticket.sessionKeyGrant.spendCap,
      sessionKeySpent: '0',
      sessionKeySetHeight: ticket.snapshotHeight,
    };

    const fallbackChain: ChainClient =
      base?.chain ?? {
        querySession: async () => defaultSessionView,
        querySessionNonce: async () => ({ nextSessionNonce: 1n }),
        createSession: async () => {
          throw new Error('shielded one-time owner client uses ShieldRelayService');
        },
        cancelOrder: async () => {
          throw new Error('chain writer unconfigured on shielded session client');
        },
        updateSessionKey: async () => {
          throw new Error('chain writer unconfigured on shielded session client');
        },
      };

    const client = new TrueOpenClient({
      ...base,
      chainId: this.chainId,
      userAddress: ticket.ownerKey.address,
      wallet: privateKeyTypedDataSigner(ticket.ownerKey.privateKey),
      chain: fallbackChain,
      ingressTransport: base?.ingressTransport ?? NOOP_INGRESS_TRANSPORT,
      ...(hub !== undefined ? { hub } : {}),
      chainReadCache: base?.chainReadCache ?? true,
    });

    client.registerLocalSessionKey(
      sessionId,
      ticket.sessionKey.privateKey,
      ticket.sessionKeyGrant.expiryHeight,
      ticket.snapshotHeight,
    );
    return client;
  }

  private buildFastSessionForTicket(
    sid: string,
    c: TrueOpenClient,
    t: PreparedShieldedSessionTicket,
  ): FastInferenceSession {
    const initialSessionState: StreamStateView = {
      sessionId: sid,
      owner: t.ownerKey.address,
      status: 'ACTIVE',
      boundBuilder: t.initialBuilder,
      balance: t.initialDeposit.toString(10),
      nextExpectedSequence: 0n,
      lastActiveHeight: t.snapshotHeight,
      openPendingCount: 0n,
      sessionKey: t.sessionKey.address,
      sessionKeyExpiryHeight: t.sessionKeyGrant.expiryHeight,
      sessionKeySpendCap: t.sessionKeyGrant.spendCap,
      sessionKeySpent: '0',
      sessionKeySetHeight: t.snapshotHeight,
    };
    return new FastInferenceSession({
      ...this.cfg.fastSessionOptions,
      client: c,
      sessionId: sid,
      initialOrderSequence: 0n,
      initialSessionState,
      ...(this.cfg.modelId !== undefined
        ? { defaultModel: { modelId: this.cfg.modelId, profileVersion: this.cfg.profileVersion ?? 1 } }
        : {}),
      ...(this.cfg.builderClientFactory !== undefined
        ? { builderClientFactory: this.cfg.builderClientFactory }
        : {}),
    });
  }

  private async submitRelay(
    ticket: PreparedShieldedSessionTicket,
    signal?: AbortSignal,
  ): Promise<ShieldedRelayOutcome> {
    if (this.cfg.relayCreateSession !== undefined) {
      return await this.cfg.relayCreateSession(ticket.relayParams, ticket);
    }
    const res = await this.cfg.relayClient!.relayCreateShieldedSession(ticket.relayParams, signal);
    return {
      ...(res.sessionId !== undefined ? { sessionId: res.sessionId } : {}),
      ...(res.txHash !== undefined ? { txHash: res.txHash } : {}),
      ...(res.changeLeafIndex !== undefined ? { changeLeafIndex: res.changeLeafIndex } : {}),
      ...(res.newRoot !== undefined ? { newRoot: res.newRoot } : {}),
    };
  }

  /**
   * Acquires a ready-to-stream privacy-protected `FastInferenceSession`:
   * - Checks out a pre-proved V2 Groth16 ticket in **`0ms` foreground proving time** when warm;
   * - Validates anchor freshness (transparently regenerating if stale) and triggers background
   *   refill for the next ticket (`poolSize >= 1`);
   * - Warms Builder connections & `drawCache` concurrently while `relayCreateSession` confirms;
   * - Returns `{ sessionId, fastSession, closeAndReshield, metrics }`.
   */
  async acquireSession(options?: AcquireShieldedSessionOptions): Promise<AcquiredShieldedSession> {
    if (options?.signal?.aborted === true) {
      throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_ABORTED', 'acquireSession aborted');
    }

    const tAcquire0 = performance.now();
    let foregroundProveMs = 0;
    let usedPreProvedTicket = false;
    let regeneratedStaleTicket = false;

    let ticket: PreparedShieldedSessionTicket | undefined;
    while (this.readyTickets.length > 0) {
      const candidate = this.readyTickets.shift()!;
      if (await this.isTicketAnchorFresh(candidate)) {
        ticket = candidate;
        usedPreProvedTicket = true;
        break;
      }
      // Stale pre-proved ticket: release its reserved nullifiers and discard.
      this.releaseTicketReservation(candidate);
      regeneratedStaleTicket = true;
    }

    if (ticket === undefined) {
      const tProve0 = performance.now();
      if (this.inflightJobs.size > 0) {
        const pendingJob = this.inflightJobs.values().next().value as Promise<PreparedShieldedSessionTicket>;
        await pendingJob;
        const fromInflight = this.readyTickets.shift();
        if (fromInflight !== undefined && (await this.isTicketAnchorFresh(fromInflight))) {
          ticket = fromInflight;
        } else if (fromInflight !== undefined) {
          this.releaseTicketReservation(fromInflight);
          regeneratedStaleTicket = true;
        }
      }
      if (ticket === undefined) {
        ticket = await this.proveFreshTicket(true);
      }
      foregroundProveMs = Math.max(0, Math.round(performance.now() - tProve0));
    }

    const provisionalSessionId = ticket.expectedSessionId;
    const prebuilt = this.prebuiltSessions.get(ticket);
    let client = prebuilt?.client ?? (await this.buildClientForTicket(provisionalSessionId, ticket));
    let fastSession = prebuilt?.fastSession ?? this.buildFastSessionForTicket(provisionalSessionId, client, ticket);
    const hasWarmableHub = (client.config?.hub ?? this.cfg.hub) !== undefined;
    let warmupPromise: Promise<FastWarmupResult | undefined> = hasWarmableHub
      ? fastSession.warmup().catch(() => undefined)
      : Promise.resolve(undefined);

    let relayOutcome: ShieldedRelayOutcome;
    try {
      relayOutcome = await this.submitRelay(ticket, options?.signal);
    } catch (relayErr) {
      // Relay failed: release nullifier reservation so notes remain spendable.
      this.releaseTicketReservation(ticket);
      throw relayErr;
    }

    const resolvedSessionId =
      relayOutcome.sessionId === undefined
        ? provisionalSessionId
        : relayOutcome.sessionId instanceof Uint8Array
          ? hash32Text(relayOutcome.sessionId)
          : hash32Text(strictHash32('session_id', relayOutcome.sessionId));

    if (resolvedSessionId !== provisionalSessionId) {
      client = await this.buildClientForTicket(resolvedSessionId, ticket);
      fastSession = this.buildFastSessionForTicket(resolvedSessionId, client, ticket);
      warmupPromise = hasWarmableHub ? fastSession.warmup().catch(() => undefined) : Promise.resolve(undefined);
    }

    if (options?.awaitWarmup === true) {
      await warmupPromise;
    }

    const checkoutAndRelayMs = Math.max(0, Math.round(performance.now() - tAcquire0));

    // Update local ShieldWalletScanner state (mark spent nullifiers & track contiguous change leaf if reported).
    if (this.cfg.scanner !== undefined) {
      for (const nf of ticket.nullifiers) {
        this.cfg.scanner.markNullifierSpent(nf, relayOutcome.confirmedHeight);
      }
      if (
        ticket.changeNote.amount > 0n &&
        relayOutcome.changeLeafIndex !== undefined &&
        relayOutcome.changeLeafIndex === this.cfg.scanner.tree.leafCount + BigInt(this.pendingTreeAppends.length)
      ) {
        this.cfg.scanner.recordKnownOwnedNote({
          leafIndex: relayOutcome.changeLeafIndex,
          insertedHeight: relayOutcome.confirmedHeight ?? ticket.snapshotHeight + 1n,
          noteKind: SHIELD_MEMO_NOTE_KIND.CHANGE,
          amount: ticket.changeNote.amount,
          rho: ticket.changeNote.rho,
          ownerBinding: ticket.changeNote.ownerBinding,
          commitment: ticket.changeNote.commitment,
          appendToTree: false,
        });
        this.pendingTreeAppends.push({
          leafIndex: relayOutcome.changeLeafIndex,
          commitment: ticket.changeNote.commitment,
        });
      }
    }

    // Schedule background refill for the next pre-proved ticket off the foreground path (poolSize >= 1).
    this.maybeRefillPoolInBackground();

    const activeTicket = ticket;
    const closeAndReshield = async (closeOpts?: CloseAndReshieldOptions): Promise<CloseAndReshieldResult> => {
      const closeMsgBytes = encodeWithdrawSession({
        signer: activeTicket.ownerKey.address,
        sessionId: resolvedSessionId,
        close: true,
      });

      const fee =
        closeOpts?.estimatedCloseFee !== undefined
          ? parseNonNegativeAmount('estimatedCloseFee', closeOpts.estimatedCloseFee)
          : 0n;
      const unusedAdminReserve = activeTicket.adminReserve > fee ? activeTicket.adminReserve - fee : 0n;

      const minReshield = closeOpts?.minReshieldAmount ?? 100_000n;
      const explicitReshield =
        closeOpts?.reshieldAmount !== undefined
          ? parsePositiveAmount('reshieldAmount', closeOpts.reshieldAmount)
          : undefined;
      if (explicitReshield !== undefined && explicitReshield > unusedAdminReserve) {
        throw invalidManager(
          `reshieldAmount ${explicitReshield.toString(10)} exceeds unusedAdminReserve ${unusedAdminReserve.toString(10)}`,
        );
      }
      const targetReshield =
        explicitReshield ?? (unusedAdminReserve >= minReshield && unusedAdminReserve > 0n ? unusedAdminReserve : 0n);

      let reshieldDeposit: PreparedReshieldDeposit | undefined;
      if (targetReshield > 0n) {
        // Re-deposit unused admin_reserve from the one-time owner account directly into x/shield
        // with a self-encrypted memo so zero funds link back to the user's main wallet!
        const rho = generateNoteRandomness();
        const noteSecretCommitment = deriveNoteSecret(this.keys.pk, rho);
        const ownerBinding = deriveOwnerBinding(activeTicket.ownerKey.addressBytes, noteSecretCommitment);
        const expectedNoteCommitment = deriveNoteCommitment(targetReshield, ownerBinding);
        const encryptedMemo = encryptShieldMemo(this.viewingKey, {
          noteKind: SHIELD_MEMO_NOTE_KIND.DEPOSIT,
          amount: targetReshield,
          rho,
        });
        const msgBytes = encodeMsgDepositShield({
          depositorAddress: activeTicket.ownerKey.address,
          amount: targetReshield.toString(10),
          noteSecretCommitment,
          encryptedMemo,
        });
        reshieldDeposit = {
          amount: targetReshield,
          depositorAddress: activeTicket.ownerKey.address,
          rho,
          noteSecretCommitment,
          ownerBinding,
          expectedNoteCommitment,
          encryptedMemo,
          msgTypeUrl: SHIELD_TYPE_URL.depositShield,
          msgBytes,
        };
      }

      const planBase: Omit<CloseAndReshieldResult, 'closeTxResult'> = {
        sessionId: resolvedSessionId,
        ownerAddress: activeTicket.ownerKey.address,
        closeMsgTypeUrl: SESSION_FUNDING_TYPE_URL.withdrawSession,
        closeMsgBytes,
        sessionRefundTarget: activeTicket.refundTarget,
        unusedAdminReserve,
        ...(reshieldDeposit !== undefined ? { reshieldDeposit } : {}),
      };

      let closeTxResult: WithdrawSessionResult | undefined;
      if (closeOpts?.ownerChainClient?.withdrawSession !== undefined) {
        closeTxResult = await closeOpts.ownerChainClient.withdrawSession({
          sessionId: resolvedSessionId,
          close: true,
        });
      } else if (this.cfg.onCloseSession !== undefined) {
        closeTxResult = await this.cfg.onCloseSession(planBase);
      }

      return {
        ...planBase,
        ...(closeTxResult !== undefined ? { closeTxResult } : {}),
      };
    };

    return {
      sessionId: resolvedSessionId,
      fastSession,
      client,
      ticket: activeTicket,
      relayOutcome,
      warmupPromise,
      metrics: {
        foregroundProveMs,
        backgroundProveMs: activeTicket.proofResult.durationMs,
        checkoutAndRelayMs,
        usedPreProvedTicket,
        regeneratedStaleTicket,
      },
      closeAndReshield,
    };
  }

  /**
   * Prepares a `ShieldJoinSplitV2` (`WITHDRAW`, `action_kind = 4`) Groth16 withdrawal proof while
   * enforcing:
   *  1. Strict devnet/localnet artifact guard (`S-3` / `S-14`);
   *  2. Dual-threshold `AnonymitySetPolicy` (`minNoteAgeBlocks` + `minAnonymitySetDelta`) (`S-5`);
   *  3. Dust-sweep amount-fingerprint guard (`S-4`), refusing unquantized or refund-note zero-change
   *     sweeps unless `allowLinkableDustSweep: true` is explicitly passed (surfacing `privacyWarning`).
   */
  async prepareWithdrawal(options: PrepareShieldWithdrawalOptions = {}): Promise<PreparedShieldWithdrawal> {
    if (options.signal?.aborted === true) {
      throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_ABORTED', 'prepareWithdrawal aborted');
    }
    assertProductionShieldArtifact(this.cfg.zkeyFile, {
      chainId: this.chainId,
      ...(this.cfg.allowDevArtifacts !== undefined ? { allowDevArtifacts: this.cfg.allowDevArtifacts } : {}),
    });

    const relayFee =
      options.relayFee !== undefined ? parseNonNegativeAmount('relayFee', options.relayFee) : this.relayFee;
    const denomPolicy = await this.resolveProtocolDenominationPolicy(options);
    const signerAddress = options.signerAddress ?? this.relayerAddress;
    canonicalAccountAddressBytes('signer_address', signerAddress);
    const recipientAddress =
      typeof this.cfg.depositAddress === 'string'
        ? this.cfg.depositAddress
        : toAccountAddress(`0x${toHex(this.depositAddressBytes)}`);

    const explicitWithdraw =
      options.withdrawAmount !== undefined && options.withdrawAmount !== 'ALL'
        ? parsePositiveAmount('withdrawAmount', options.withdrawAmount)
        : undefined;
    if (explicitWithdraw !== undefined) {
      assertValidShieldDenomination(explicitWithdraw, denomPolicy.shieldDenominations);
    }
    const sweepAll = options.sweepAll === true || options.withdrawAmount === 'ALL' || explicitWithdraw === undefined;
    const minRequired = explicitWithdraw !== undefined ? explicitWithdraw + relayFee : relayFee + 1n;

    const { selected, merkleRoot, currentHeight } = await this.selectInputsAndSnapshot(
      minRequired,
      options.anonymitySetPolicy,
      sweepAll && explicitWithdraw === undefined,
    );

    // R2-SDK-05: Immediately reserve selected withdrawal input nullifiers in reservedNullifiersHex
    // so concurrent background session pre-proving never selects an in-flight withdrawal note!
    const shouldReserve = options.reserveNullifiers ?? true;
    const newlyReservedHexes: string[] = [];
    if (shouldReserve) {
      for (const n of selected) {
        const h = toHex(n.nullifier);
        if (!this.reservedNullifiersHex.has(h)) {
          this.reservedNullifiersHex.add(h);
          newlyReservedHexes.push(h);
        }
      }
    }

    try {
      const totalIn = selected.reduce((sum, n) => sum + BigInt(n.amount), 0n);
      let withdrawAmount: bigint;
      if (sweepAll && explicitWithdraw === undefined) {
        const availableAfterFee = totalIn - relayFee;
        if (availableAfterFee <= 0n) {
          throw invalidManager(
            `relayFee (${relayFee.toString(10)}) meets or exceeds selected inputs (${totalIn.toString(10)})`,
          );
        }
        // R3-SDK-07: Pick the largest valid denomination <= (totalIn - relayFee), keeping any
        // remainder as shielded change; throw SHIELD_WITHDRAW_DENOMINATION_INVALID only when
        // (totalIn - relayFee) is smaller than the minimum allowed denomination.
        let largestDenom: bigint | undefined;
        for (let i = denomPolicy.shieldDenominations.length - 1; i >= 0; i--) {
          const d = denomPolicy.shieldDenominations[i]!;
          if (d <= availableAfterFee) {
            largestDenom = d;
            break;
          }
        }
        withdrawAmount =
          largestDenom !== undefined
            ? largestDenom
            : assertValidShieldDenomination(availableAfterFee, denomPolicy.shieldDenominations);
      } else {
        withdrawAmount = explicitWithdraw!;
      }
      if (withdrawAmount <= 0n || withdrawAmount + relayFee > totalIn) {
        throw invalidManager(
          `withdrawAmount (${withdrawAmount.toString(10)}) + relayFee (${relayFee.toString(10)}) exceeds selected inputs (${totalIn.toString(10)})`,
        );
      }
      assertValidShieldDenomination(withdrawAmount, denomPolicy.shieldDenominations);
      const changeAmount = totalIn - withdrawAmount - relayFee;

      // Enforce R2-SDK-04 + S-4 Dust-Sweep Fingerprint Guard BEFORE spending CPU on Groth16 proving!
      const hasRefundInput = selected.some((n) => n.salt !== undefined && !isZero32(n.salt));
      const dustCheck = assertUnlinkableWithdrawAmounts({
        withdrawAmount,
        relayFee,
        changeAmount,
        hasRefundInput,
        shieldDenominations: denomPolicy.shieldDenominations,
        relayFeeQuantizationStep: denomPolicy.relayFeeQuantizationStep,
        ...(options.denominationQuantum !== undefined ? { denominationQuantum: options.denominationQuantum } : {}),
        ...(options.relayFeeQuantum !== undefined ? { relayFeeQuantum: options.relayFeeQuantum } : {}),
        ...(options.allowLinkableDustSweep !== undefined
          ? { allowLinkableDustSweep: options.allowLinkableDustSweep }
          : {}),
      });
      if (dustCheck.warning !== undefined) {
        options.onPrivacyWarning?.(dustCheck.warning);
      }

      let changeNote: PreparedShieldedChangeNote;
      if (changeAmount > 0n) {
        const changeRho = generateNoteRandomness();
        const changeSecret = deriveNoteSecret(this.keys.pk, changeRho);
        const changeOwnerBinding = deriveOwnerBinding(this.depositAddressBytes, changeSecret);
        const changeCommitment = deriveNoteCommitment(changeAmount, changeOwnerBinding);
        const changeEncryptedMemo = encryptShieldMemo(this.viewingKey, {
          noteKind: SHIELD_MEMO_NOTE_KIND.CHANGE,
          amount: changeAmount,
          rho: changeRho,
        });
        changeNote = {
          amount: changeAmount,
          rho: changeRho,
          noteSecret: changeSecret,
          ownerBinding: changeOwnerBinding,
          commitment: changeCommitment,
          encryptedMemo: changeEncryptedMemo,
        };
      } else {
        changeNote = {
          amount: 0n,
          rho: ZERO32,
          noteSecret: ZERO32,
          ownerBinding: ZERO32,
          commitment: ZERO32,
          encryptedMemo: EMPTY_BYTES,
        };
      }

      const binding = shieldWithdrawBindingV1({
        chainId: this.chainId,
        circuitVersion: this.circuitVersion,
        signerAddress,
        recipientAddress,
        withdrawAmount,
        relayFee,
        changeCommitment: changeNote.commitment,
        ...(changeNote.encryptedMemo.length > 0 ? { changeEncryptedMemo: changeNote.encryptedMemo } : {}),
      });

      const witness = buildWithdrawV2Witness({
        sk: this.cfg.spendSecret,
        depositAddress: this.depositAddressBytes,
        recipientAddress: this.depositAddressBytes,
        merkleRoot,
        inputs: selected,
        withdrawAmount,
        relayFee,
        changeAmount,
        changeRho: changeNote.rho,
        changeCommitment: changeNote.commitment,
        bindingHashFr: binding.fr253,
        shieldDenominations: denomPolicy.shieldDenominations,
        relayFeeQuantizationStep: denomPolicy.relayFeeQuantizationStep,
        ...(options.allowLinkableDustSweep !== undefined
          ? { allowLinkableDustSweep: options.allowLinkableDustSweep }
          : {}),
        ...(options.denominationQuantum !== undefined ? { denominationQuantum: options.denominationQuantum } : {}),
        ...(options.relayFeeQuantum !== undefined ? { relayFeeQuantum: options.relayFeeQuantum } : {}),
      });
      const nullifiers = witnessNullifiersBytes(witness);
      if (shouldReserve) {
        for (const nf of nullifiers) {
          const h = toHex(nf);
          if (!this.reservedNullifiersHex.has(h)) {
            this.reservedNullifiersHex.add(h);
            newlyReservedHexes.push(h);
          }
        }
      }

      const proofResult = await proveShieldFast(witness, this.cfg.wasmFile, this.cfg.zkeyFile, {
        ...this.cfg.proverOptions,
        useWorkerThread: this.cfg.useWorkerThread ?? true,
        allowFallback: this.cfg.proverOptions?.allowFallback ?? true,
        chainId: this.chainId,
        ...(this.cfg.allowDevArtifacts !== undefined ? { allowDevArtifacts: this.cfg.allowDevArtifacts } : {}),
      });

      const relayParams: RelayWithdrawShieldParams = {
        signerAddress,
        recipientAddress,
        circuitVersion: this.circuitVersion,
        proof: proofResult.proof,
        merkleRoot: new Uint8Array(merkleRoot),
        nullifiers,
        changeCommitment: changeNote.commitment,
        withdrawAmount: withdrawAmount.toString(10),
        relayFee: relayFee.toString(10),
        ...(changeNote.encryptedMemo.length > 0 ? { changeEncryptedMemo: changeNote.encryptedMemo } : {}),
      };

      return {
        snapshotHeight: currentHeight,
        circuitVersion: this.circuitVersion,
        merkleRoot: new Uint8Array(merkleRoot),
        inputLeafIndices: selected.map((s) => BigInt(s.leafIndex)),
        nullifiers,
        recipientAddress,
        signerAddress,
        withdrawAmount,
        relayFee,
        changeNote,
        proofResult,
        relayParams,
        ...(dustCheck.warning !== undefined ? { privacyWarning: dustCheck.warning } : {}),
      };
    } catch (err) {
      for (const h of newlyReservedHexes) {
        this.reservedNullifiersHex.delete(h);
      }
      throw err;
    }
  }

  /**
   * Prepares and relays a `MsgWithdrawShield` withdrawal via `config.relayWithdraw` or
   * `config.relayClient.relayWithdrawShield`, updating local scanner spent nullifiers & change note.
   */
  async withdraw(
    options: PrepareShieldWithdrawalOptions = {},
  ): Promise<{ readonly prepared: PreparedShieldWithdrawal; readonly outcome: ShieldedWithdrawOutcome }> {
    if (this.cfg.relayWithdraw === undefined && this.cfg.relayClient?.relayWithdrawShield === undefined) {
      throw invalidManager('either relayWithdraw callback or relayClient.relayWithdrawShield is required for withdraw()');
    }
    const prepared = await this.prepareWithdrawal(options);
    let outcome: ShieldedWithdrawOutcome;
    try {
      if (this.cfg.relayWithdraw !== undefined) {
        outcome = await this.cfg.relayWithdraw(prepared.relayParams, prepared);
      } else {
        const res = await this.cfg.relayClient!.relayWithdrawShield!(prepared.relayParams, options.signal);
        outcome = {
          ...(res.txHash !== undefined ? { txHash: res.txHash } : {}),
          ...(res.changeLeafIndex !== undefined ? { changeLeafIndex: res.changeLeafIndex } : {}),
          ...(res.newRoot !== undefined ? { newRoot: res.newRoot } : {}),
        };
      }
    } catch (relayErr) {
      this.releaseWithdrawalReservation(prepared);
      throw relayErr;
    }
    if (this.cfg.scanner !== undefined) {
      for (const nf of prepared.nullifiers) {
        this.cfg.scanner.markNullifierSpent(nf, outcome.confirmedHeight);
      }
      if (
        prepared.changeNote.amount > 0n &&
        outcome.changeLeafIndex !== undefined &&
        outcome.changeLeafIndex === this.cfg.scanner.tree.leafCount + BigInt(this.pendingTreeAppends.length)
      ) {
        this.cfg.scanner.recordKnownOwnedNote({
          leafIndex: outcome.changeLeafIndex,
          insertedHeight: outcome.confirmedHeight ?? prepared.snapshotHeight + 1n,
          noteKind: SHIELD_MEMO_NOTE_KIND.CHANGE,
          amount: prepared.changeNote.amount,
          rho: prepared.changeNote.rho,
          ownerBinding: prepared.changeNote.ownerBinding,
          commitment: prepared.changeNote.commitment,
          appendToTree: false,
        });
        this.pendingTreeAppends.push({
          leafIndex: outcome.changeLeafIndex,
          commitment: prepared.changeNote.commitment,
        });
      }
    }
    return { prepared, outcome };
  }
}
