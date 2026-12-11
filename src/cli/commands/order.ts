import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileOpenTaskStore } from '../open-task-file-store';
import { sha256 } from '../../codec/hash';
import { hash32Text } from '../../codec/hash32';
import { buildContext, explicitNexusTransport, fetchDescriptorBytes, fetchLike, nexusTransport } from '../context';
import type { CliConfig } from '../config';
import type { TaskOrderIntent } from '../../order/task-order-input';
import { defaultGenerationParams } from '../../order/task-order-input';
import { TASK_TYPE, DEADLINE_LATENCY_CLASS } from '../../order/task-order';
import { TrueOpenError } from '../../errors/errors';
import { FastInferenceSession } from '../../fast-session';
import { TrueOpenClient } from '../../client';
import { HubReader, RestChainReader } from '../../index';
import type { ChainClient } from '../../index';
import { privateKeyTypedDataSigner } from '../../signer/typed-data-signer';
import { secp256k1PublicKey } from '../../signer/secp256k1';
import { ethSecp256k1Address } from '../../signer/eth-secp256k1';
import { fromHex } from '../../util/bytes';
import { loadShieldPassphrase, loadShieldedSessionIdentity } from './shield';

const AMOUNT_FIELDS = ['priceBid', 'maxFee', 'assignmentPriorityFee', 'txFeeReserve'] as const;

/**
 * Every field the order file has. All of them are required and nothing else is accepted: each one
 * goes into task_hash, so a default would sign something the user never wrote, and an unknown key is
 * usually a field from an older order format that would otherwise be dropped without a word.
 */
export const ORDER_FILE_FIELDS = [
  'modelId',
  'profileVersion',
  'taskType',
  'inputBucket',
  'outputBudgetBucket',
  'maxOutputTokens',
  'maxOutputDurationMs',
  ...AMOUNT_FIELDS,
  'earliestSubmitHeight',
  'orderExpireHeight',
  'latencyClass',
] as const;

function orderFileError(message: string): TrueOpenError {
  return new TrueOpenError('SDK_LOCAL', 'CLI_ORDER_FILE_INVALID', `order file: ${message}`);
}

/** A non-negative integer given as a JSON number or a decimal string. */
function uint(key: string, value: unknown): bigint {
  if (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) return BigInt(value);
  if (typeof value === 'string' && /^[0-9]+$/.test(value)) return BigInt(value);
  throw orderFileError(`field ${key} must be a non-negative integer, got ${JSON.stringify(value)}`);
}

function uint32(key: string, value: unknown): number {
  const n = uint(key, value);
  if (n > 0xffff_ffffn) throw orderFileError(`field ${key} does not fit in uint32`);
  return Number(n);
}

/**
 * Required positive uint32.
 *
 * Zero is rejected here rather than two layers down: both node (task_order.go) and
 * validateTaskOrderScalarScope refuse a zero profile_version or output_budget_bucket, but they
 * report it as "task order scalar scope is invalid", which names no field. The point of parsing
 * the order file strictly is that the message says which field is wrong.
 */
function positive32(key: string, value: unknown): number {
  const n = uint32(key, value);
  if (n === 0) throw orderFileError(`field ${key} must be a positive integer, got ${JSON.stringify(value)}`);
  return n;
}

/** Required positive uint64 (no default: it goes into task_hash). */
function positive(key: string, value: unknown): bigint {
  const n = uint(key, value);
  if (n === 0n) throw orderFileError(`field ${key} must be a positive integer, got ${JSON.stringify(value)}`);
  return n;
}

/** An enum given by name or numeric value; UNSPECIFIED and unknown values are refused. */
function enumValue(key: string, table: Record<string, number>, value: unknown): number {
  const known = Object.entries(table).filter(([name]) => name !== 'UNSPECIFIED');
  const hit =
    typeof value === 'string' && !/^[0-9]+$/.test(value)
      ? known.find(([name]) => name === value)
      : known.find(([, n]) => BigInt(n) === uint(key, value));
  if (hit === undefined) {
    throw orderFileError(`field ${key} must be one of ${known.map(([name]) => name).join(' | ')}, got ${JSON.stringify(value)}`);
  }
  return hit[1];
}

/**
 * Read order-file JSON -> TaskOrderIntent.
 *
 * Since TaskOrderV3 was frozen, the order no longer carries reward_bucket / profile_resource_tier /
 * order_value / infer_timeout_blocks -- all of these are now derived by the Keeper, and submitting them
 * is rejected. Fee fields are Amount (decimal text atomic units).
 */
export function parseOrderFile(path: string, payload: Uint8Array): TaskOrderIntent {
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(path, 'utf8'));
  } catch (e) {
    throw new TrueOpenError('SDK_LOCAL', 'CLI_ORDER_FILE_INVALID', `order file ${path} is not readable JSON`, { cause: e });
  }
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) throw orderFileError('must be a JSON object');
  const o = raw as Record<string, unknown>;
  const allowed = new Set<string>(ORDER_FILE_FIELDS);
  const unknown = Object.keys(o).filter((k) => !allowed.has(k));
  if (unknown.length > 0) {
    throw orderFileError(`unknown field(s) ${unknown.join(', ')}; accepted fields are ${ORDER_FILE_FIELDS.join(', ')}`);
  }
  const missing = ORDER_FILE_FIELDS.filter((k) => o[k] === undefined || o[k] === null || o[k] === '');
  if (missing.length > 0) {
    throw orderFileError(`missing required field(s) ${missing.join(', ')} (each goes into task_hash; the SDK will not fill in a default for you)`);
  }

  const modelId = o['modelId'];
  if (typeof modelId !== 'string') throw orderFileError('field modelId must be a Hash32 string, 0x followed by 64 lowercase hex characters');
  const amountOf = (k: (typeof AMOUNT_FIELDS)[number]): { atomicUnits: string } => ({ atomicUnits: uint(k, o[k]).toString() });

  return {
    modelId,
    profileVersion: positive32('profileVersion', o['profileVersion']),
    taskType: enumValue('taskType', TASK_TYPE, o['taskType']),
    payload,
    inputBucket: uint32('inputBucket', o['inputBucket']),
    outputBudgetBucket: positive32('outputBudgetBucket', o['outputBudgetBucket']),
    // These two go into GenerationParamsV1 -> task_hash. If maxOutputTokens is too small, the
    // response gets cut off mid-sentence and the user has no way of knowing what limit they signed.
    generationParams: defaultGenerationParams(
      positive('maxOutputTokens', o['maxOutputTokens']),
      positive('maxOutputDurationMs', o['maxOutputDurationMs']),
    ),
    amounts: {
      priceBid: amountOf('priceBid'),
      maxFee: amountOf('maxFee'),
      assignmentPriorityFee: amountOf('assignmentPriorityFee'),
      txFeeReserve: amountOf('txFeeReserve'),
    },
    earliestSubmitHeight: positive('earliestSubmitHeight', o['earliestSubmitHeight']),
    orderExpireHeight: positive('orderExpireHeight', o['orderExpireHeight']),
    latencyClass: enumValue('latencyClass', DEADLINE_LATENCY_CLASS, o['latencyClass']),
  };
}

/** Where `order submit` records the orders it sends: `<stateDir>/opentask`. */
export function openTaskStateDir(cfg: CliConfig): string {
  return join(cfg.stateDir, 'opentask');
}

/**
 * `order submit`. Each order sent is recorded first, under its idempotency key, in a file-backed
 * OpenTaskStore (openTaskStateDir), so running the same command again after a lost response or a
 * crash resends that exact order, or prints it once the chain recorded it, and never places a
 * second order at the next sequence. The default key is `<session>:<seq>` with --seq, otherwise
 * `<session>:<sha256(payload)>`: a deliberate second order with the same payload needs its own
 * --idempotency-key.
 */
export async function cmdOrderSubmit(
  cfg: CliConfig,
  mnemonic: string,
  a: { orderFile: string; session: string; seq?: string; payloadFile: string; idempotencyKey?: string },
): Promise<unknown> {
  const payload = new Uint8Array(readFileSync(a.payloadFile));
  const order = parseOrderFile(a.orderFile, payload);
  const seq = a.seq === undefined ? undefined : BigInt(a.seq);
  // Without --seq the sequence is read from chain by openTask (the sole source of truth), or taken
  // from the recorded order on a retry; the key must not depend on it, or a retry after the first
  // attempt was admitted would get a new key and a second order.
  const idempotencyKey = a.idempotencyKey ?? `${a.session}:${seq !== undefined ? seq.toString() : hash32Text(sha256(payload))}`;
  // OpenTask needs on-chain context and Task Builder routing, so we always build the context via deterministic routing.
  const ctx = await buildContext(cfg, mnemonic, {
    nexus: true,
    key: true,
    deterministic: true,
    openTaskStore: fileOpenTaskStore(openTaskStateDir(cfg)),
  });
  try {
    return await ctx.client.openTask({
      sessionId: a.session,
      ...(seq !== undefined ? { orderSequence: seq } : {}),
      order,
      idempotencyKey,
    });
  } finally {
    await ctx.dispose();
  }
}

/** Arguments of `order submit-imgvid` (commander camelCase). */
export interface OrderSubmitImgvidArgs {
  model: string;
  profileVersion?: string;
  workUnits: string;
  prompt?: string;
  promptFile?: string;
  negativePrompt?: string;
  seed?: string;
  guidanceMilli: string;
  priceBid?: string;
  maxFee?: string;
  txFeeReserve?: string;
  expireBlocks?: string;
  latencyClass?: string;
  inputBucket?: string;
  outputBudgetBucket?: string;
  session?: string;
  seq?: string;
  idempotencyKey?: string;
  quoteOnly?: boolean;
}

function argError(message: string): TrueOpenError {
  return new TrueOpenError('SDK_LOCAL', 'CLI_ARGUMENT_INVALID', message);
}

/** A non-negative integer argument (a decimal string). */
function argUint(name: string, value: string): bigint {
  if (!/^[0-9]+$/.test(value)) throw argError(`--${name} must be a non-negative integer, got ${JSON.stringify(value)}`);
  return BigInt(value);
}

/**
 * `order submit-imgvid`: one image/video order from the chain's facts. The profile's manifest and
 * step checker registry are read and verified, the spec is the one whose work units are
 * `--work-units`, the input is the four-field JSON of wire#69 §4.2 (the seed drawn at random
 * unless `--seed` is given), and the price defaults to the profile's reference price with
 * `max_fee` at the quote's `requiredMaxFee` (plus `--tx-fee-reserve`). The quote is printed with
 * the result; `--quote-only` prints the open specs and the quote and signs nothing.
 *
 * A retry of the same order after a lost response must repeat the seed (printed in the result) or
 * pass the same `--idempotency-key`: a fresh seed is a different order.
 */
export async function cmdOrderSubmitImgvid(cfg: CliConfig, mnemonic: string, a: OrderSubmitImgvidArgs): Promise<unknown> {
  const quoteOnly = a.quoteOnly === true;
  const profileVersion = argUint('profile-version', a.profileVersion ?? '1');
  const workUnits = argUint('work-units', a.workUnits);
  const guidanceMilli = Number(argUint('guidance-milli', a.guidanceMilli));
  if (a.prompt === undefined && a.promptFile === undefined) throw argError('one of --prompt or --prompt-file is required');
  const prompt = a.prompt ?? readFileSync(a.promptFile!, 'utf8');
  const seed = a.seed === undefined ? undefined : argUint('seed', a.seed);
  const priceBid = a.priceBid === undefined ? undefined : argUint('price-bid', a.priceBid);
  const txFeeReserve = argUint('tx-fee-reserve', a.txFeeReserve ?? '0');
  const expireBlocks = argUint('expire-blocks', a.expireBlocks ?? '1000');
  const latencyClass = enumValue('latencyClass', DEADLINE_LATENCY_CLASS, a.latencyClass ?? 'STANDARD');
  const inputBucket = Number(argUint('input-bucket', a.inputBucket ?? '1'));
  const outputBudgetBucket = Number(argUint('output-budget-bucket', a.outputBudgetBucket ?? '1'));
  if (!quoteOnly && a.session === undefined) throw argError('--session is required (or --quote-only to price the order without sending it)');

  const ctx = await buildContext(
    cfg,
    quoteOnly ? undefined : mnemonic,
    quoteOnly ? { manifest: true } : { nexus: true, key: true, deterministic: true, manifest: true, openTaskStore: fileOpenTaskStore(openTaskStateDir(cfg)) },
  );
  try {
    const parts = await ctx.client.prepareImgvidOrder({
      modelId: a.model,
      profileVersion,
      workUnits,
      prompt,
      ...(a.negativePrompt !== undefined ? { negativePrompt: a.negativePrompt } : {}),
      ...(seed !== undefined ? { seed } : {}),
      guidanceMilli,
      ...(priceBid !== undefined ? { priceBid } : {}),
    });
    const maxFee = a.maxFee === undefined ? parts.quote.requiredMaxFee + txFeeReserve : argUint('max-fee', a.maxFee);
    const imgvid = {
      model: a.model,
      profileVersion,
      entry: parts.registration.registered.name,
      taskType: parts.taskType,
      spec: parts.spec,
      openSpecs: parts.registration.openSpecs,
      input: { ...parts.input, seed: parts.input.seed.toString() },
      quote: parts.quote,
      maxFee,
    };
    if (quoteOnly) return imgvid;

    const session = a.session!;
    const seq = a.seq === undefined ? undefined : argUint('seq', a.seq);
    const idempotencyKey = a.idempotencyKey ?? `${session}:${seq !== undefined ? seq.toString() : hash32Text(sha256(parts.payload))}`;
    const height = await ctx.hub.getLatestHeight();
    const order: TaskOrderIntent = {
      modelId: a.model,
      profileVersion: Number(profileVersion),
      taskType: parts.taskType,
      payload: parts.payload,
      inputBucket,
      outputBudgetBucket,
      generationParams: parts.generationParams,
      amounts: {
        priceBid: { atomicUnits: parts.quote.priceBid.toString() },
        maxFee: { atomicUnits: maxFee.toString() },
        assignmentPriorityFee: { atomicUnits: '0' },
        txFeeReserve: { atomicUnits: txFeeReserve.toString() },
      },
      earliestSubmitHeight: height,
      orderExpireHeight: height + expireBlocks,
      latencyClass,
    };
    const res = await ctx.client.openTask({
      sessionId: session,
      ...(seq !== undefined ? { orderSequence: seq } : {}),
      order,
      idempotencyKey,
      inputMediaType: parts.inputMediaType,
    });
    return { ...res, imgvid };
  } finally {
    await ctx.dispose();
  }
}

export async function cmdOrderCancel(cfg: CliConfig, mnemonic: string, a: { session: string; seq: string }): Promise<unknown> {
  const ctx = await buildContext(cfg, mnemonic, { write: true, key: true });
  try {
    return await ctx.client.cancelOrder(a.session, BigInt(a.seq));
  } finally {
    await ctx.dispose();
  }
}

/**
 * `order run-fast`: submits an order AND immediately streams verified pre-record tokens via
 * `FastInferenceSession` (multi-Builder hedged `beforeRecord` streaming + warm `DispatchDrawCache`).
 *
 * When `--shielded-session` is set, loads the encrypted one-time `(ownerKey, sessionKey)` created
 * by `trueopen shield create-session` and signs off-chain without ever touching the user's main mnemonic!
 */
export async function cmdOrderRunFast(
  cfg: CliConfig,
  mnemonic: string,
  a: {
    orderFile: string;
    session: string;
    seq?: string;
    payloadFile: string;
    idempotencyKey?: string;
    shieldedSession?: boolean;
    passphraseFile?: string;
    onChunkText?: (text: string) => void;
    onReset?: () => void;
  },
  deps?: {
    readonly clientOverride?: TrueOpenClient;
    readonly env?: NodeJS.ProcessEnv;
  },
): Promise<unknown> {
  const payload = new Uint8Array(readFileSync(a.payloadFile));
  const order = parseOrderFile(a.orderFile, payload);
  const seq = a.seq === undefined ? undefined : BigInt(a.seq);

  let client: TrueOpenClient;
  let dispose = async (): Promise<void> => {};

  if (deps?.clientOverride !== undefined) {
    client = deps.clientOverride;
    if (a.shieldedSession === true) {
      const passphrase = loadShieldPassphrase(a.passphraseFile, deps?.env);
      const { sessionIdentity } = loadShieldedSessionIdentity(cfg.stateDir, a.session, passphrase, cfg.prefix);
      client.registerLocalSessionKey(a.session, sessionIdentity.privkey, 9_999_999_999n, 0n);
    }
  } else if (a.shieldedSession === true) {
    const passphrase = loadShieldPassphrase(a.passphraseFile, deps?.env);
    const { sessionIdentity, record } = loadShieldedSessionIdentity(cfg.stateDir, a.session, passphrase, cfg.prefix);
    const ownerPriv = fromHex(record.ownerPrivHex);
    const ownerPub = secp256k1PublicKey(ownerPriv);
    const ownerAddress = ethSecp256k1Address(ownerPub, cfg.prefix);
    const restUrl = cfg.requireRest();
    const hub = new HubReader({ baseUrl: restUrl, fetch: fetchLike });
    const taskReader = new RestChainReader({ baseUrl: restUrl, fetch: fetchLike });
    const dieWrite = async (): Promise<never> => {
      throw new TrueOpenError('SDK_LOCAL', 'CLI_WRITE_REQUIRES_RPC', 'shielded fast order signing is strictly off-chain');
    };
    const roChain: ChainClient = {
      querySession: (id) => taskReader.querySession(id),
      querySessionNonce: (addr) => taskReader.querySessionNonce(addr),
      createSession: dieWrite,
      cancelOrder: dieWrite,
      updateSessionKey: dieWrite,
    };
    const firstEndpoint = cfg.nexusUrl ?? 'http://nexus.unused.invalid';
    client = new TrueOpenClient({
      chainId: cfg.chainId ?? record.chainId,
      userAddress: ownerAddress,
      chain: roChain,
      wallet: privateKeyTypedDataSigner(ownerPriv),
      ...(cfg.signatureChainId !== undefined ? { signatureChainId: cfg.signatureChainId } : {}),
      ...(cfg.feeDenom !== undefined ? { feeDenom: cfg.feeDenom } : {}),
      hub,
      taskReader,
      openTaskStore: fileOpenTaskStore(openTaskStateDir(cfg)),
      ingressTransport: cfg.nexusUrl
        ? explicitNexusTransport(firstEndpoint, cfg.nexusTlsPubkeyHash ?? '')
        : nexusTransport(firstEndpoint, ''),
      fetchDescriptor: fetchDescriptorBytes,
      ingressTransportFactory: nexusTransport,
    });
    const sessionState = await taskReader.querySession(a.session);
    const expiryH = sessionState.sessionKeyExpiryHeight > 0n ? sessionState.sessionKeyExpiryHeight : 9_999_999_999n;
    client.registerLocalSessionKey(a.session, sessionIdentity.privkey, expiryH, sessionState.sessionKeySetHeight);
  } else {
    const ctx = await buildContext(cfg, mnemonic, {
      nexus: true,
      key: true,
      deterministic: true,
      openTaskStore: fileOpenTaskStore(openTaskStateDir(cfg)),
    });
    client = ctx.client;
    dispose = ctx.dispose;
  }

  try {
    const fast = new FastInferenceSession({
      client,
      sessionId: a.session,
      defaultModel: { modelId: order.modelId, profileVersion: order.profileVersion },
    });
    await fast.warmup();
    let fullText = '';
    for await (const ev of fast.streamTask({
      order,
      ...(seq !== undefined ? { orderSequence: seq } : {}),
      ...(a.idempotencyKey !== undefined ? { idempotencyKey: a.idempotencyKey } : {}),
    })) {
      if (ev.kind === 'reset') {
        a.onReset?.();
        if (a.onChunkText === undefined && !cfg.json && fullText.length > 0) {
          if (!fullText.endsWith('\n')) {
            process.stdout.write('\n');
          }
          process.stderr.write('[trueopen] pre-record stream reset; discarding provisional prefix and replaying committed output\n');
        }
        fullText = '';
      } else if (ev.kind === 'chunk') {
        fullText += ev.text;
        if (a.onChunkText !== undefined) {
          a.onChunkText(ev.text);
        } else if (!cfg.json) {
          process.stdout.write(ev.text);
        }
      }
    }
    if (a.onChunkText === undefined && !cfg.json && fullText.length > 0 && !fullText.endsWith('\n')) {
      process.stdout.write('\n');
    }
    return {
      text: fullText,
      telemetry: fast.lastTelemetry,
    };
  } finally {
    await dispose();
  }
}
