import { existsSync, mkdtempSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { create } from '@bufbuild/protobuf';
import { bech32 } from '@scure/base';
import { afterEach, describe, expect, it } from 'vitest';
import { RelayCreateShieldedSessionResponseSchema } from '../../src/gen/nexus/v1/shield_relay_pb';
import { resolveConfig } from '../../src/cli/config';
import {
  cmdShieldCreateSession,
  cmdShieldInit,
  cmdShieldPrepareDeposit,
  cmdShieldStatus,
  cmdShieldSync,
  loadShieldedSessionIdentity,
} from '../../src/cli/commands/shield';
import { hash32Text } from '../../src/codec/hash32';
import { bytesToBase64 } from '../../src/codec/wire';
import {
  SHIELD_MEMO_NOTE_KIND,
  ShieldRelayStatusV1,
  deriveNoteCommitment,
  deriveNoteSecret,
  deriveOwnerBinding,
  deriveShieldKeys,
  deriveShieldViewingKey,
  encryptShieldMemo,
  generateNoteRandomness,
  generateShieldSpendSecret,
  shieldRefundSaltV1,
} from '../../src/shield/index';
import type { ShieldFetchLike } from '../../src/shield/index';
import { toHex } from '../../src/util/bytes';

const REPO_ROOT = resolve(__dirname, '../..');
const V2_WASM_PATH = resolve(
  REPO_ROOT,
  'circuits/shield/build/shield_joinsplit_v2_js/shield_joinsplit_v2.wasm',
);
const V2_ZKEY_PATH = resolve(REPO_ROOT, 'circuits/shield/build/shield_joinsplit_v2_final.zkey');
// The V2 circuit is built locally (circuits/shield/build is not committed); without it the
// proof this test makes cannot run, as in shielded-session-manager.test.ts.
const HAS_LOCAL_V2_BUILD = existsSync(V2_WASM_PATH) && existsSync(V2_ZKEY_PATH);

function bech32Addr(fillByte: number): string {
  return bech32.encode('trueopen', bech32.toWords(new Uint8Array(20).fill(fillByte)));
}

describe('CLI Shield Wallet Store, Incremental Sync & Anonymous Session Key Persistence', () => {
  const tempDirs: string[] = [];
  afterEach(() => {
    for (const d of tempDirs.splice(0)) {
      rmSync(d, { recursive: true, force: true });
    }
  });

  it.skipIf(!HAS_LOCAL_V2_BUILD)(
    'initializes 0600 scrypt+AES-256-GCM store, rejects wrong passphrase, syncs deposit + auto-refund notes incrementally, proves V2 CreateShieldedSession, and persists unlinkable sessionKey',
    async () => {
      const dir = mkdtempSync(join(tmpdir(), 'trueopen-cli-shield-'));
      tempDirs.push(dir);

      const secret = generateShieldSpendSecret();
      const secretFile = join(dir, 'sk.hex');
      writeFileSync(secretFile, `0x${toHex(secret)}\n`, { mode: 0o600 });

      const depositAddress = bech32Addr(0x44);
      const relayerAddress = bech32Addr(0x77);
      const builderAddress = bech32Addr(0x88);
      const chainId = 'trueopen-localnet-1';
      const env = { TRUEOPEN_SHIELD_PASSPHRASE: 'correct-horse-battery-staple' };

      const cfg = resolveConfig(
        {
          stateDir: join(dir, 'state'),
          chainId,
          restUrl: 'http://127.0.0.1:1317',
          json: true,
        },
        env,
      );

      // 1. Initialize encrypted shield wallet
      const initRes = (await cmdShieldInit(
        cfg,
        { depositAddress, secretFile },
        env,
      )) as { walletPath: string; statePath: string; spendPublicKey: string };
      expect(initRes.spendPublicKey).toMatch(/^0x[0-9a-f]{64}$/);
      // Verify 0600 file permissions on POSIX
      expect(statSync(initRes.walletPath).mode & 0o777).toBe(0o600);
      expect(statSync(initRes.statePath).mode & 0o777).toBe(0o600);

      // Wrong passphrase fails closed
      await expect(
        cmdShieldStatus(cfg, {}, { TRUEOPEN_SHIELD_PASSPHRASE: 'wrong-password-1234' }),
      ).rejects.toThrow(/failed to decrypt local shield wallet store/);

      // 2. Prepare deposit commitment + 72B encrypted memo
      const prepDep = (await cmdShieldPrepareDeposit(
        cfg,
        { amount: '5000000' },
        env,
      )) as { noteCommitment: string; encryptedMemoHex: string; typeUrl: string };
      expect(prepDep.noteCommitment).toMatch(/^0x[0-9a-f]{64}$/);
      expect(prepDep.typeUrl).toBe('/shield.v1.MsgDepositShield');

      // 3. Simulate /TrueOpen/shield/v1/notes with 1 foreign leaf + 1 owned deposit + 1 EndBlocker session auto-refund leaf!
      const keys = deriveShieldKeys(secret);
      const vk = deriveShieldViewingKey(secret);

      const foreignCm = hash32Text(new Uint8Array(32).fill(0x05));
      const rhoDeposit = generateNoteRandomness();
      const cmDeposit = deriveNoteCommitment(
        5_000_000n,
        deriveOwnerBinding(depositAddress, deriveNoteSecret(keys.pk, rhoDeposit)),
      );
      const memoDeposit = encryptShieldMemo(vk, {
        noteKind: SHIELD_MEMO_NOTE_KIND.DEPOSIT,
        amount: 5_000_000n,
        rho: rhoDeposit,
      });

      const refundSessionId = `0x${'cc'.repeat(32)}`;
      const rhoRefund = generateNoteRandomness();
      const refundSalt = shieldRefundSaltV1(chainId, refundSessionId, 1n).fr253;
      const cmRefund = deriveNoteCommitment(
        1_250_000n,
        deriveOwnerBinding(depositAddress, deriveNoteSecret(keys.pk, rhoRefund)),
        refundSalt,
      );
      const memoRefund = encryptShieldMemo(vk, {
        noteKind: SHIELD_MEMO_NOTE_KIND.REFUND,
        amount: 1_250_000n,
        rho: rhoRefund,
      });

      const mockFetch: ShieldFetchLike = async (url: string) => {
        expect(url).toContain('/TrueOpen/shield/v1/notes');
        return {
          ok: true,
          status: 200,
          async json() {
            return {
              notes: [
                {
                  leaf_index: '0',
                  note_commitment: foreignCm,
                  inserted_height: '40',
                  encrypted_memo: '',
                },
                {
                  leaf_index: '1',
                  note_commitment: hash32Text(cmDeposit),
                  inserted_height: '45',
                  encrypted_memo: bytesToBase64(memoDeposit),
                },
                {
                  leaf_index: '2',
                  note_commitment: hash32Text(cmRefund),
                  inserted_height: '50',
                  encrypted_memo: bytesToBase64(memoRefund),
                  refund_provenance: {
                    session_id: refundSessionId,
                    payout_seq: '1',
                    amount: { atomic_units: '1250000' },
                  },
                },
              ],
              page: { next_page_token: '' },
            };
          },
        };
      };

      const syncRes = (await cmdShieldSync(cfg, {}, { fetch: mockFetch, env })) as {
        insertedLeaves: number;
        spendableBalance: string;
        newlyDiscoveredNotes: Array<{ noteKind: number; amount: string }>;
      };
      expect(syncRes.insertedLeaves).toBe(3);
      expect(syncRes.newlyDiscoveredNotes).toHaveLength(2);
      expect(syncRes.spendableBalance).toBe('6250000');

      const statusBefore = (await cmdShieldStatus(cfg, {}, env)) as {
        spendableBalance: string;
        unspentNoteCount: number;
      };
      expect(statusBefore.spendableBalance).toBe('6250000');
      expect(statusBefore.unspentNoteCount).toBe(2);

      // 4. Prove real V2 CreateShieldedSession via CLI & verify encrypted one-time sessionKey persistence!
      const created = (await cmdShieldCreateSession(
        cfg,
        {
          deposit: '2000000',
          adminReserve: '100000',
          relayFee: '50000',
          relayer: relayerAddress,
          builder: builderAddress,
          wasm: V2_WASM_PATH,
          zkey: V2_ZKEY_PATH,
        },
        {
          currentHeight: 100n,
          env,
          relayClient: {
            relayCreateShieldedSession: async (params) => {
              expect(params.circuitVersion).toBe(5);
              expect(params.proof.length).toBe(128);
              return create(RelayCreateShieldedSessionResponseSchema, {
                relayStatus: ShieldRelayStatusV1.SUBMITTED,
                sessionId: new Uint8Array(32).fill(0xab),
                txHash: new Uint8Array(32).fill(0xcd),
                changeLeafIndex: 3n,
                code: 0,
                reason: '',
              });
            },
          },
        },
      )) as {
        sessionId: string;
        ownerAddress: string;
        sessionKeyAddress: string;
        credentialsPath: string;
        spendableBalanceAfter: string;
      };

      expect(created.sessionId).toBe(`0x${'ab'.repeat(32)}`);
      expect(statSync(created.credentialsPath).mode & 0o777).toBe(0o600);
      // 6,250,000 - (2,000,000 + 100,000 + 50,000) = 4,100,000 spendable remaining (including locally tracked change note!)
      expect(created.spendableBalanceAfter).toBe('4100000');

      const loadedSession = loadShieldedSessionIdentity(cfg.stateDir, created.sessionId, env.TRUEOPEN_SHIELD_PASSPHRASE);
      expect(loadedSession.sessionIdentity.address).toBe(created.sessionKeyAddress);
      expect(loadedSession.record.ownerAddress).toBe(created.ownerAddress);
      // Unlinkable: neither one-time owner nor sessionKey equals depositAddress!
      expect(created.ownerAddress).not.toBe(depositAddress);
      expect(created.sessionKeyAddress).not.toBe(depositAddress);
    },
    120_000,
  );

  it('[R3-SDK-06] keeps RPC /block_results refund-event discovery disabled by default in cmdShieldSync unless --discover-refund-events is explicitly enabled', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'trueopen-cli-shield-r3-06-'));
    tempDirs.push(dir);

    const secret = generateShieldSpendSecret();
    const secretFile = join(dir, 'sk.hex');
    writeFileSync(secretFile, `0x${toHex(secret)}\n`, { mode: 0o600 });

    const depositAddress = bech32Addr(0x49);
    const chainId = 'trueopen-localnet-1';
    const env = { TRUEOPEN_SHIELD_PASSPHRASE: 'correct-horse-battery-staple' };

    const cfgDefault = resolveConfig(
      {
        stateDir: join(dir, 'state-default'),
        chainId,
        restUrl: 'http://127.0.0.1:1317',
        rpcUrl: 'http://127.0.0.1:26657',
        json: true,
      },
      env,
    );
    await cmdShieldInit(cfgDefault, { depositAddress, secretFile }, env);

    const cfgOptIn = resolveConfig(
      {
        stateDir: join(dir, 'state-optin'),
        chainId,
        restUrl: 'http://127.0.0.1:1317',
        rpcUrl: 'http://127.0.0.1:26657',
        json: true,
      },
      env,
    );
    await cmdShieldInit(cfgOptIn, { depositAddress, secretFile }, env);

    const keys = deriveShieldKeys(secret);
    const vk = deriveShieldViewingKey(secret);
    const refundSessionId = `0x${'dd'.repeat(32)}`;
    const rhoRefund = generateNoteRandomness();
    const refundSalt = shieldRefundSaltV1(chainId, refundSessionId, 1n).fr253;
    const cmRefund = deriveNoteCommitment(
      450_000n,
      deriveOwnerBinding(depositAddress, deriveNoteSecret(keys.pk, rhoRefund)),
      refundSalt,
    );
    // Pre-created session refund memo has placeholder amount 0n:
    const memoRefundZero = encryptShieldMemo(vk, {
      noteKind: SHIELD_MEMO_NOTE_KIND.REFUND,
      amount: 0n,
      rho: rhoRefund,
    });

    const requestedUrls: string[] = [];
    const mockFetch: ShieldFetchLike = async (url: string) => {
      requestedUrls.push(url);
      if (url.includes('/TrueOpen/shield/v1/notes')) {
        return {
          ok: true,
          status: 200,
          async json() {
            return {
              notes: [
                {
                  leaf_index: '0',
                  note_commitment: hash32Text(cmRefund),
                  inserted_height: '77',
                  encrypted_memo: bytesToBase64(memoRefundZero),
                  refund_provenance: {
                    session_id: refundSessionId,
                    payout_seq: '1',
                  },
                },
              ],
              page: { next_page_token: '' },
            };
          },
        };
      }
      if (url.includes('/block_results?height=77')) {
        return {
          ok: true,
          status: 200,
          async json() {
            return {
              result: {
                finalize_block_events: [
                  {
                    type: 'shield.v1.EventShieldRefundNoteInserted',
                    attributes: [
                      { key: 'session_id', value: JSON.stringify(refundSessionId) },
                      { key: 'payout_seq', value: '"1"' },
                      { key: 'leaf_index', value: '"0"' },
                      { key: 'amount', value: '{"atomic_units":"450000"}' },
                    ],
                  },
                ],
              },
            };
          },
        };
      }
      throw new Error(`unexpected URL: ${url}`);
    };

    // 1. Default `shield sync` (without `discoverRefundEvents: true`) MUST NOT query `/block_results` even when `rpcUrl` is configured!
    const resDefault = (await cmdShieldSync(cfgDefault, {}, { fetch: mockFetch, env })) as {
      spendableBalance: string;
    };
    expect(requestedUrls.some((u) => u.includes('/block_results'))).toBe(false);
    expect(resDefault.spendableBalance).toBe('0');

    // 2. Explicit opt-in `discoverRefundEvents: true` (`--discover-refund-events`) queries `/block_results?height=77` and recovers 450,000!
    requestedUrls.length = 0;
    const resOptIn = (await cmdShieldSync(
      cfgOptIn,
      { discoverRefundEvents: true },
      { fetch: mockFetch, env },
    )) as { spendableBalance: string };
    expect(requestedUrls.some((u) => u.includes('/block_results?height=77'))).toBe(true);
    expect(resOptIn.spendableBalance).toBe('450000');
  });
});
