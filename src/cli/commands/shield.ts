import { createCipheriv, createDecipheriv, randomBytes, scryptSync } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import type { Transport } from '@connectrpc/connect';
import { TrueOpenError } from '../../errors/errors';
import { hash32Text, strictHash32 } from '../../codec/hash32';
import { HubReader } from '../../index';
import { shieldRelayTransport } from '../../node';
import { ethSecp256k1Address } from '../../signer/eth-secp256k1';
import { secp256k1PublicKey } from '../../signer/secp256k1';
import {
  SHIELD_MEMO_NOTE_KIND,
  SHIELD_TYPE_URL,
  ShieldMerkleTree,
  ShieldRelayClient,
  ShieldWalletScanner,
  ShieldedSessionManager,
  createPrivateShieldReader,
  createRpcShieldRefundEventSource,
  deriveNoteCommitment,
  deriveNoteSecret,
  deriveOwnerBinding,
  deriveShieldKeys,
  deriveShieldViewingKey,
  encodeMsgDepositShield,
  encryptShieldMemo,
  generateNoteRandomness,
  generateShieldSpendSecret,
} from '../../shield/index';
import type {
  ShieldFetchLike,
  ShieldMerkleTreeSnapshot,
  ShieldMemoNoteKind,
  ShieldRefundEventSource,
  TrackedShieldNote,
} from '../../shield/index';
import { fromHex, toHex } from '../../util/bytes';
import type { CliConfig } from '../config';
import { fetchLike, resolveNexusCandidateEndpoints } from '../context';
import type { Identity } from '../context';

const SCRYPT_PARAMS = { N: 16384, r: 8, p: 1 } as const;
const GCM_IV_BYTES = 12;
const SALT_BYTES = 16;

export interface EncryptedEnvelopeV1 {
  readonly version: 1;
  readonly kdf: 'scrypt';
  readonly cipher: 'aes-256-gcm';
  readonly saltHex: string;
  readonly ivHex: string;
  readonly tagHex: string;
  readonly ciphertextHex: string;
}

interface StoredShieldWalletPayload {
  readonly spendSecretHex: string;
  readonly depositAddress: string;
  readonly chainId: string;
  readonly createdAtIso: string;
}

interface StoredTrackedNoteRecord {
  readonly leafIndex: string;
  readonly insertedHeight: string;
  readonly noteKind: ShieldMemoNoteKind;
  readonly amount: string;
  readonly rhoHex: string;
  readonly saltHex: string;
  readonly ownerBindingHex: string;
  readonly commitmentHex: string;
  readonly spent: boolean;
  readonly spentHeight?: string;
}

interface StoredShieldStatePayload {
  readonly chainId: string;
  readonly depositAddress: string;
  readonly updatedAtIso: string;
  readonly tree: ShieldMerkleTreeSnapshot;
  readonly notes: readonly StoredTrackedNoteRecord[];
  readonly knownRefundAmounts?: Record<string, string>;
}

export interface StoredShieldedSessionCredentials {
  readonly sessionId: string;
  readonly chainId: string;
  readonly ownerPrivHex: string;
  readonly ownerAddress: string;
  readonly sessionPrivHex: string;
  readonly sessionAddress: string;
  readonly initialBuilder: string;
  readonly depositAmount: string;
  readonly adminReserve: string;
  readonly createdAtIso: string;
}

function shieldCliError(code: string, message: string): TrueOpenError {
  return new TrueOpenError('SDK_LOCAL', code, message);
}

/**
 * Loads the shield wallet encryption passphrase from `--passphrase-file` or
 * `TRUEOPEN_SHIELD_PASSPHRASE`. Plaintext CLI password arguments are never accepted.
 */
export function loadShieldPassphrase(
  passphraseFile?: string,
  env: NodeJS.ProcessEnv = process.env,
): string {
  const raw =
    passphraseFile !== undefined && passphraseFile !== ''
      ? readFileSync(passphraseFile, 'utf8').trim()
      : (env['TRUEOPEN_SHIELD_PASSPHRASE'] ?? '').trim();
  if (raw.length < 8) {
    throw new TrueOpenError(
      'SDK_AUTH',
      'CLI_SHIELD_PASSPHRASE_REQUIRED',
      'shield wallet passphrase (>= 8 chars) required via --passphrase-file <path> or TRUEOPEN_SHIELD_PASSPHRASE',
    );
  }
  return raw;
}

export function encryptJsonEnvelope(payload: unknown, passphrase: string): EncryptedEnvelopeV1 {
  const salt = randomBytes(SALT_BYTES);
  const iv = randomBytes(GCM_IV_BYTES);
  const key = scryptSync(passphrase, salt, 32, SCRYPT_PARAMS);
  try {
    const cipher = createCipheriv('aes-256-gcm', key, iv);
    const plain = Buffer.from(JSON.stringify(payload), 'utf8');
    const enc = Buffer.concat([cipher.update(plain), cipher.final()]);
    const tag = cipher.getAuthTag();
    return {
      version: 1,
      kdf: 'scrypt',
      cipher: 'aes-256-gcm',
      saltHex: salt.toString('hex'),
      ivHex: iv.toString('hex'),
      tagHex: tag.toString('hex'),
      ciphertextHex: enc.toString('hex'),
    };
  } finally {
    key.fill(0);
  }
}

export function decryptJsonEnvelope<T>(envelope: EncryptedEnvelopeV1, passphrase: string): T {
  if (
    envelope?.version !== 1 ||
    envelope.kdf !== 'scrypt' ||
    envelope.cipher !== 'aes-256-gcm'
  ) {
    throw shieldCliError('CLI_SHIELD_STORE_CORRUPT', 'unsupported encrypted shield store envelope');
  }
  const salt = Buffer.from(envelope.saltHex, 'hex');
  const iv = Buffer.from(envelope.ivHex, 'hex');
  const tag = Buffer.from(envelope.tagHex, 'hex');
  const ciphertext = Buffer.from(envelope.ciphertextHex, 'hex');
  const key = scryptSync(passphrase, salt, 32, SCRYPT_PARAMS);
  try {
    const decipher = createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(tag);
    const plain = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    return JSON.parse(plain.toString('utf8')) as T;
  } catch (e) {
    throw new TrueOpenError(
      'SDK_AUTH',
      'CLI_SHIELD_DECRYPT_FAILED',
      'failed to decrypt local shield wallet store (wrong passphrase or corrupted file)',
      { cause: e },
    );
  } finally {
    key.fill(0);
  }
}

function writePrivateFileAtomic(filePath: string, contents: string): void {
  mkdirSync(dirname(filePath), { recursive: true, mode: 0o700 });
  const tmp = `${filePath}.tmp.${process.pid}`;
  writeFileSync(tmp, contents, { encoding: 'utf8', mode: 0o600 });
  chmodSync(tmp, 0o600);
  renameSync(tmp, filePath);
}

export function shieldStateRoot(stateDir: string): string {
  return join(stateDir, 'shield');
}

function walletFilePath(stateDir: string): string {
  return join(shieldStateRoot(stateDir), 'wallet.enc.json');
}

function scannerStateFilePath(stateDir: string): string {
  return join(shieldStateRoot(stateDir), 'state.enc.json');
}

function sessionCredFilePath(stateDir: string, sessionId: string): string {
  const norm = hash32Text(strictHash32('session_id', sessionId));
  return join(shieldStateRoot(stateDir), 'sessions', `${norm}.enc.json`);
}

function loadEncryptedWalletAndScanner(
  stateDir: string,
  passphrase: string,
): {
  readonly spendSecret: Uint8Array;
  readonly depositAddress: string;
  readonly chainId: string;
  readonly scanner: ShieldWalletScanner;
  readonly knownRefundAmounts: Map<string, bigint>;
} {
  const wPath = walletFilePath(stateDir);
  if (!existsSync(wPath)) {
    throw shieldCliError(
      'CLI_SHIELD_NOT_INITIALIZED',
      `shield wallet not found at ${wPath}; run 'trueopen shield init' first`,
    );
  }
  const env = JSON.parse(readFileSync(wPath, 'utf8')) as EncryptedEnvelopeV1;
  const wallet = decryptJsonEnvelope<StoredShieldWalletPayload>(env, passphrase);
  const spendSecret = fromHex(wallet.spendSecretHex);

  const sPath = scannerStateFilePath(stateDir);
  const knownRefundAmounts = new Map<string, bigint>();
  let tree: ShieldMerkleTree | undefined;
  let storedNotes: readonly StoredTrackedNoteRecord[] = [];
  if (existsSync(sPath)) {
    const sEnv = JSON.parse(readFileSync(sPath, 'utf8')) as EncryptedEnvelopeV1;
    const st = decryptJsonEnvelope<StoredShieldStatePayload>(sEnv, passphrase);
    tree = ShieldMerkleTree.fromSnapshot(st.tree);
    storedNotes = st.notes;
    for (const [k, v] of Object.entries(st.knownRefundAmounts ?? {})) {
      knownRefundAmounts.set(k, BigInt(v));
    }
  }

  const scanner = new ShieldWalletScanner({
    spendSecret,
    depositAddress: wallet.depositAddress,
    chainId: wallet.chainId,
    ...(tree !== undefined ? { tree } : {}),
    knownRefundAmounts,
  });

  for (const n of storedNotes) {
    const rec = scanner.recordKnownOwnedNote({
      leafIndex: BigInt(n.leafIndex),
      insertedHeight: BigInt(n.insertedHeight),
      noteKind: n.noteKind,
      amount: BigInt(n.amount),
      rho: fromHex(n.rhoHex),
      ownerBinding: fromHex(n.ownerBindingHex),
      commitment: strictHash32('commitment', n.commitmentHex),
      salt: fromHex(n.saltHex),
      appendToTree: false,
    });
    if (n.spent) {
      scanner.markNullifierSpent(
        rec.nullifier,
        n.spentHeight !== undefined ? BigInt(n.spentHeight) : undefined,
      );
    }
  }

  return {
    spendSecret,
    depositAddress: wallet.depositAddress,
    chainId: wallet.chainId,
    scanner,
    knownRefundAmounts,
  };
}

function saveEncryptedScannerState(
  stateDir: string,
  passphrase: string,
  chainId: string,
  depositAddress: string,
  scanner: ShieldWalletScanner,
  knownRefundAmounts?: ReadonlyMap<string, bigint>,
): void {
  const snap = scanner.exportTreeSnapshot({ compact: true });
  const notes: StoredTrackedNoteRecord[] = scanner.getTrackedNotes().map((n: TrackedShieldNote) => ({
    leafIndex: n.leafIndex.toString(10),
    insertedHeight: n.insertedHeight.toString(10),
    noteKind: n.noteKind,
    amount: n.amount.toString(10),
    rhoHex: toHex(n.rho),
    saltHex: toHex(n.salt),
    ownerBindingHex: toHex(n.ownerBinding),
    commitmentHex: n.commitmentHex,
    spent: n.spent,
    ...(n.spentHeight !== undefined ? { spentHeight: n.spentHeight.toString(10) } : {}),
  }));
  const refundMap: Record<string, string> = {};
  if (knownRefundAmounts !== undefined) {
    for (const [k, v] of knownRefundAmounts.entries()) {
      refundMap[k] = v.toString(10);
    }
  }
  const payload: StoredShieldStatePayload = {
    chainId,
    depositAddress,
    updatedAtIso: new Date().toISOString(),
    tree: snap,
    notes,
    knownRefundAmounts: refundMap,
  };
  const enc = encryptJsonEnvelope(payload, passphrase);
  writePrivateFileAtomic(scannerStateFilePath(stateDir), JSON.stringify(enc, null, 2) + '\n');
}

/**
 * Loads encrypted one-time shielded session credentials saved by `shield create-session`,
 * returning the delegated `sessionKey` `Identity` for unlinkable off-chain order signing.
 */
export function loadShieldedSessionIdentity(
  stateDir: string,
  sessionId: string,
  passphrase: string,
  prefix = 'trueopen',
): { readonly sessionIdentity: Identity; readonly record: StoredShieldedSessionCredentials } {
  const path = sessionCredFilePath(stateDir, sessionId);
  if (!existsSync(path)) {
    throw shieldCliError(
      'CLI_SHIELD_SESSION_NOT_FOUND',
      `encrypted shielded session credentials not found at ${path}`,
    );
  }
  const env = JSON.parse(readFileSync(path, 'utf8')) as EncryptedEnvelopeV1;
  const record = decryptJsonEnvelope<StoredShieldedSessionCredentials>(env, passphrase);
  const privkey = fromHex(record.sessionPrivHex);
  const pubKey = secp256k1PublicKey(privkey);
  const address = ethSecp256k1Address(pubKey, prefix);
  return {
    sessionIdentity: { privkey, pubKey, address },
    record,
  };
}

export function saveShieldedSessionCredentials(
  stateDir: string,
  passphrase: string,
  creds: StoredShieldedSessionCredentials,
): string {
  const path = sessionCredFilePath(stateDir, creds.sessionId);
  const enc = encryptJsonEnvelope(creds, passphrase);
  writePrivateFileAtomic(path, JSON.stringify(enc, null, 2) + '\n');
  return path;
}

/** `trueopen shield init`: creates or imports encrypted local shield key & note store (`0600`). */
export async function cmdShieldInit(
  cfg: CliConfig,
  a: {
    depositAddress: string;
    passphraseFile?: string;
    secretFile?: string;
    force?: boolean;
  },
  env: NodeJS.ProcessEnv = process.env,
): Promise<unknown> {
  const chainId = cfg.requireChainId();
  const passphrase = loadShieldPassphrase(a.passphraseFile, env);
  const wPath = walletFilePath(cfg.stateDir);
  if (existsSync(wPath) && a.force !== true) {
    throw shieldCliError(
      'CLI_SHIELD_ALREADY_INITIALIZED',
      `shield wallet already exists at ${wPath} (pass --force to overwrite)`,
    );
  }
  const spendSecret =
    a.secretFile !== undefined && a.secretFile !== ''
      ? strictHash32('spend_secret', readFileSync(a.secretFile, 'utf8').trim())
      : generateShieldSpendSecret();
  const keys = deriveShieldKeys(spendSecret);
  const walletPayload: StoredShieldWalletPayload = {
    spendSecretHex: toHex(spendSecret),
    depositAddress: a.depositAddress.trim(),
    chainId,
    createdAtIso: new Date().toISOString(),
  };
  writePrivateFileAtomic(
    wPath,
    JSON.stringify(encryptJsonEnvelope(walletPayload, passphrase), null, 2) + '\n',
  );
  const scanner = new ShieldWalletScanner({
    spendSecret,
    depositAddress: walletPayload.depositAddress,
    chainId,
  });
  saveEncryptedScannerState(cfg.stateDir, passphrase, chainId, walletPayload.depositAddress, scanner);

  return {
    walletPath: wPath,
    statePath: scannerStateFilePath(cfg.stateDir),
    chainId,
    depositAddress: walletPayload.depositAddress,
    spendPublicKey: hash32Text(keys.pk),
  };
}

/**
 * `trueopen shield sync`: incrementally scans `/TrueOpen/shield/v1/notes` via privacy-preserving
 * `createPrivateShieldReader` (blocking linkable single-leaf queries) and decrypts owned deposit,
 * change, and EndBlocker session auto-refund memos (`2-Byte View Tag`).
 */
export async function cmdShieldSync(
  cfg: CliConfig,
  a: { passphraseFile?: string; pageLimit?: string; discoverRefundEvents?: boolean },
  deps?: {
    readonly fetch?: ShieldFetchLike;
    readonly refundEventSource?: ShieldRefundEventSource;
    readonly env?: NodeJS.ProcessEnv;
  },
): Promise<unknown> {
  const passphrase = loadShieldPassphrase(a.passphraseFile, deps?.env);
  const loaded = loadEncryptedWalletAndScanner(cfg.stateDir, passphrase);
  const effectiveFetch = deps?.fetch ?? (fetchLike as unknown as ShieldFetchLike);
  const reader = createPrivateShieldReader({
    baseUrl: cfg.requireRest(),
    fetch: effectiveFetch,
  });
  const refundEventSource =
    deps?.refundEventSource ??
    (a.discoverRefundEvents === true && cfg.rpcUrl !== undefined && cfg.rpcUrl !== ''
      ? createRpcShieldRefundEventSource({ rpcUrl: cfg.rpcUrl, fetch: effectiveFetch })
      : undefined);
  const limit = a.pageLimit !== undefined ? Number(a.pageLimit) : 200;
  const syncRes = await loaded.scanner.syncFromReader(reader, {
    limit,
    ...(refundEventSource !== undefined ? { refundEventSource } : {}),
  });
  saveEncryptedScannerState(
    cfg.stateDir,
    passphrase,
    loaded.chainId,
    loaded.depositAddress,
    loaded.scanner,
    loaded.scanner.exportKnownRefundAmounts(),
  );
  return {
    chainId: loaded.chainId,
    depositAddress: loaded.depositAddress,
    insertedLeaves: syncRes.inserted,
    treeLeafCount: syncRes.leafCount.toString(10),
    currentRoot: hash32Text(syncRes.root),
    newlyDiscoveredNotes: syncRes.newlyDiscovered.map((n) => ({
      leafIndex: n.leafIndex.toString(10),
      noteKind: n.noteKind,
      amount: n.amount.toString(10),
      commitment: n.commitmentHex,
    })),
    spendableBalance: loaded.scanner.getSpendableBalance().toString(10),
    stats: syncRes.stats,
  };
}

/** `trueopen shield status`: prints locally tracked notes and spendable balance (0 network calls). */
export async function cmdShieldStatus(
  cfg: CliConfig,
  a: { passphraseFile?: string },
  env: NodeJS.ProcessEnv = process.env,
): Promise<unknown> {
  const passphrase = loadShieldPassphrase(a.passphraseFile, env);
  const loaded = loadEncryptedWalletAndScanner(cfg.stateDir, passphrase);
  const notes = loaded.scanner.getTrackedNotes();
  return {
    chainId: loaded.chainId,
    depositAddress: loaded.depositAddress,
    treeLeafCount: loaded.scanner.tree.leafCount.toString(10),
    currentRoot: hash32Text(loaded.scanner.tree.root),
    spendableBalance: loaded.scanner.getSpendableBalance().toString(10),
    unspentNoteCount: notes.filter((n) => !n.spent).length,
    totalTrackedNotes: notes.length,
    notes: notes.map((n) => ({
      leafIndex: n.leafIndex.toString(10),
      insertedHeight: n.insertedHeight.toString(10),
      noteKind: n.noteKind,
      amount: n.amount.toString(10),
      spent: n.spent,
      commitment: n.commitmentHex,
    })),
  };
}

/** `trueopen shield prepare-deposit`: builds commitment + 72B encrypted memo for `MsgDepositShield`. */
export async function cmdShieldPrepareDeposit(
  cfg: CliConfig,
  a: { amount: string; passphraseFile?: string },
  env: NodeJS.ProcessEnv = process.env,
): Promise<unknown> {
  const passphrase = loadShieldPassphrase(a.passphraseFile, env);
  const loaded = loadEncryptedWalletAndScanner(cfg.stateDir, passphrase);
  const amount = BigInt(a.amount);
  const keys = deriveShieldKeys(loaded.spendSecret);
  const vk = deriveShieldViewingKey(loaded.spendSecret);
  const rho = generateNoteRandomness();
  const noteSecret = deriveNoteSecret(keys.pk, rho);
  const ownerBinding = deriveOwnerBinding(loaded.depositAddress, noteSecret);
  const commitment = deriveNoteCommitment(amount, ownerBinding);
  const encryptedMemo = encryptShieldMemo(vk, {
    noteKind: SHIELD_MEMO_NOTE_KIND.DEPOSIT,
    amount,
    rho,
  });
  const encodedMsgBytes = encodeMsgDepositShield({
    depositorAddress: loaded.depositAddress,
    amount: amount.toString(10),
    noteSecretCommitment: noteSecret,
    encryptedMemo,
  });
  return {
    depositor: loaded.depositAddress,
    amount: amount.toString(10),
    noteCommitment: hash32Text(commitment),
    encryptedMemoHex: `0x${toHex(encryptedMemo)}`,
    encodedMsgHex: `0x${toHex(encodedMsgBytes)}`,
    typeUrl: SHIELD_TYPE_URL.depositShield,
  };
}

/**
 * `trueopen shield builders`: discovers active Builders on chain and probes `GetShieldRelayPolicy`
 * over native HTTP/2 TLS gRPC (`ShieldRelayService`) to find privacy-relay-capable Builders.
 */
export async function cmdShieldBuilders(
  cfg: CliConfig,
  deps?: {
    readonly transportFactory?: (endpoint: string, tlsPin: string) => Transport;
  },
): Promise<unknown> {
  const hub = new HubReader({ baseUrl: cfg.requireRest(), fetch: fetchLike });
  const endpoints = await resolveNexusCandidateEndpoints({ ...cfg, auto: cfg.nexusUrl === undefined ? true : cfg.auto }, hub);
  const results = await Promise.all(
    endpoints.map(async (ep) => {
      try {
        const transport = deps?.transportFactory
          ? deps.transportFactory(ep.serviceEndpoint, ep.tlsPubkeyHash)
          : shieldRelayTransport(
              ep.serviceEndpoint,
              ep.tlsPubkeyHash,
              cfg.allowPrivateAddresses ? { allowPrivateAddresses: true } : {},
            );
        const relay = new ShieldRelayClient(transport);
        const policy = await relay.getPolicy();
        return {
          builderAddress: ep.builderAddress,
          serviceEndpoint: ep.serviceEndpoint,
          tlsPubkeyHash: ep.tlsPubkeyHash,
          relayEnabled: policy.relayEnabled,
          relayerAddress: policy.relayerAddress,
          minRelayFee: policy.minRelayFee?.atomicUnits ?? '0',
          maxRelayFee: policy.maxRelayFee?.atomicUnits ?? '0',
          supportedCircuitVersions: policy.supportedCircuitVersions,
        };
      } catch (e) {
        return {
          builderAddress: ep.builderAddress,
          serviceEndpoint: ep.serviceEndpoint,
          tlsPubkeyHash: ep.tlsPubkeyHash,
          relayEnabled: false,
          error: e instanceof Error ? e.message : String(e),
        };
      }
    }),
  );
  return {
    builders: results,
    eligibleBuilders: results.filter((r) => r.relayEnabled),
  };
}

/**
 * `trueopen shield create-session`: generates an unlinkable `ShieldJoinSplitV2` Groth16 proof
 * (enforcing the mainnet dev-artifact guard!), relays `MsgCreateShieldedSession` via
 * `ShieldRelayClient` (zero user gas, zero IP logging), and encrypts the one-time
 * `(ownerKey, sessionKey)` locally for instant `trueopen order run-fast --shielded-session`.
 */
export async function cmdShieldCreateSession(
  cfg: CliConfig,
  a: {
    deposit: string;
    adminReserve: string;
    relayFee: string;
    relayer: string;
    builder?: string;
    wasm: string;
    zkey: string;
    passphraseFile?: string;
  },
  deps?: {
    readonly relayClient?: Pick<ShieldRelayClient, 'relayCreateShieldedSession'>;
    readonly currentHeight?: bigint;
    readonly env?: NodeJS.ProcessEnv;
  },
): Promise<unknown> {
  const passphrase = loadShieldPassphrase(a.passphraseFile, deps?.env);
  const loaded = loadEncryptedWalletAndScanner(cfg.stateDir, passphrase);
  const chainId = cfg.chainId ?? loaded.chainId;

  const getCurrentHeight = async (): Promise<bigint> => {
    if (deps?.currentHeight !== undefined) return deps.currentHeight;
    const hub = new HubReader({ baseUrl: cfg.requireRest(), fetch: fetchLike });
    return hub.getLatestHeight();
  };

  let relayClient = deps?.relayClient;
  if (relayClient === undefined) {
    const endpoint = cfg.nexusUrl;
    if (!endpoint) {
      throw shieldCliError(
        'CLI_SHIELD_NEXUS_REQUIRED',
        'provide --nexus-url (and --nexus-tls-pubkey-hash) of a ShieldRelayService-enabled Builder',
      );
    }
    relayClient = new ShieldRelayClient(
      shieldRelayTransport(
        endpoint,
        cfg.nexusTlsPubkeyHash ?? '',
        cfg.allowPrivateAddresses ? { allowPrivateAddresses: true } : {},
      ),
    );
  }

  const manager = new ShieldedSessionManager({
    chainId,
    spendSecret: loaded.spendSecret,
    depositAddress: loaded.depositAddress,
    wasmFile: a.wasm,
    zkeyFile: a.zkey,
    scanner: loaded.scanner,
    getCurrentHeight,
    depositAmount: a.deposit,
    adminReserve: a.adminReserve,
    relayFee: a.relayFee,
    relayerAddress: a.relayer,
    initialBuilder: a.builder ?? a.relayer,
    poolSize: 0,
    useWorkerThread: true,
    relayClient,
  });

  const acquired = await manager.acquireSession();
  const sessionBech32Address = ethSecp256k1Address(
    secp256k1PublicKey(acquired.ticket.sessionKey.privateKey),
    cfg.prefix,
  );
  const savedCredPath = saveShieldedSessionCredentials(cfg.stateDir, passphrase, {
    sessionId: acquired.sessionId,
    chainId,
    ownerPrivHex: toHex(acquired.ticket.ownerKey.privateKey),
    ownerAddress: acquired.ticket.ownerKey.address,
    sessionPrivHex: toHex(acquired.ticket.sessionKey.privateKey),
    sessionAddress: sessionBech32Address,
    initialBuilder: a.builder ?? a.relayer,
    depositAmount: a.deposit,
    adminReserve: a.adminReserve,
    createdAtIso: new Date().toISOString(),
  });
  saveEncryptedScannerState(
    cfg.stateDir,
    passphrase,
    loaded.chainId,
    loaded.depositAddress,
    loaded.scanner,
    loaded.knownRefundAmounts,
  );

  return {
    sessionId: acquired.sessionId,
    ownerAddress: acquired.ticket.ownerKey.address,
    sessionKeyAddress: sessionBech32Address,
    credentialsPath: savedCredPath,
    spendableBalanceAfter: loaded.scanner.getSpendableBalance().toString(10),
    metrics: acquired.metrics,
  };
}
