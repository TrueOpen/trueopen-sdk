import { execFileSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { bech32 } from '@scure/base';
import { describe, expect, it } from 'vitest';
import { hash32Text } from '../../src/codec/hash32';
import { bytesToBase64 } from '../../src/codec/wire';
import {
  SHIELD_DEV_ARTIFACT_FORBIDDEN,
  SHIELD_MEMO_NOTE_KIND,
  SHIELD_V2_ACTION_KIND,
  ShieldWalletScanner,
  deriveNoteCommitment,
  deriveNoteSecret,
  deriveOwnerBinding,
  deriveShieldKeys,
  deriveShieldViewingKey,
  encryptShieldMemo,
  generateNoteRandomness,
  generateShieldSpendSecret,
  ShieldedSessionManager,
  tryDecryptShieldMemo,
} from '../../src/shield/index';
import type { RelayCreateShieldedSessionParams } from '../../src/shield/index';
import { verifyIsolatedSessionOwnerProof } from '../../src/session/isolated-session';

const REPO_ROOT = resolve(__dirname, '../..');
const V2_WASM_PATH = resolve(
  REPO_ROOT,
  'circuits/shield/build/shield_joinsplit_v2_js/shield_joinsplit_v2.wasm',
);
const V2_ZKEY_PATH = resolve(REPO_ROOT, 'circuits/shield/build/shield_joinsplit_v2_final.zkey');
const V2_VK_JSON_PATH = resolve(REPO_ROOT, 'circuits/shield/build/shield_joinsplit_v2_vk.json');

function bech32Addr(fillByte: number): string {
  return bech32.encode('trueopen', bech32.toWords(new Uint8Array(20).fill(fillByte)));
}

describe('ShieldedSessionManager Zero-Wait Pre-Proved V2 Groth16 Ticket Pipeline', () => {
  it(
    'pre-warms a real V2 Groth16 CreateShieldedSession ticket in background worker_threads and checks out + relays in foreground with 0ms proving time (<5ms total)',
    async () => {
      expect(existsSync(V2_WASM_PATH)).toBe(true);
      expect(existsSync(V2_ZKEY_PATH)).toBe(true);

      const chainId = 'trueopen-localnet-1';
      const depositAddress = bech32Addr(0x33);
      const relayerAddress = bech32Addr(0x71);
      const initialBuilder = bech32Addr(0x72);

      const sk = generateShieldSpendSecret();
      const keys = deriveShieldKeys(sk);
      const vk = deriveShieldViewingKey(sk);

      const scanner = new ShieldWalletScanner({
        spendSecret: sk,
        depositAddress,
        chainId,
      });

      // Seed 2 owned deposit notes (5 USDC + 5 USDC) into local scanner so both pre-warm and background refill succeed!
      for (let i = 0; i < 2; i++) {
        const rho = generateNoteRandomness();
        const amount = 5_000_000n;
        const cm = deriveNoteCommitment(amount, deriveOwnerBinding(depositAddress, deriveNoteSecret(keys.pk, rho)));
        const memo = encryptShieldMemo(vk, {
          noteKind: SHIELD_MEMO_NOTE_KIND.DEPOSIT,
          amount,
          rho,
        });
        scanner.scanLeaves([
          {
            leafIndex: BigInt(i),
            noteCommitment: hash32Text(cm),
            insertedHeight: 50n + BigInt(i),
            encryptedMemoBase64: bytesToBase64(memo),
          },
        ]);
      }
      expect(scanner.getSpendableBalance()).toBe(10_000_000n);

      let relayedCalls = 0;
      let capturedRelayParams: RelayCreateShieldedSessionParams | undefined;
      let currentChainHeight = 100n;

      const manager = new ShieldedSessionManager({
        chainId,
        spendSecret: sk,
        depositAddress,
        wasmFile: V2_WASM_PATH,
        zkeyFile: V2_ZKEY_PATH,
        scanner,
        getCurrentHeight: () => currentChainHeight,
        depositAmount: 2_000_000n,
        adminReserve: 100_000n,
        relayFee: 50_000n,
        relayerAddress,
        initialBuilder,
        poolSize: 1,
        useWorkerThread: true,
        relayCreateSession: async (params, ticket) => {
          relayedCalls++;
          capturedRelayParams = params;
          return {
            sessionId: ticket.expectedSessionId,
            txHash: `0x${'ab'.repeat(32)}`,
            changeLeafIndex: scanner.tree.leafCount,
            confirmedHeight: currentChainHeight + 1n,
          };
        },
      });

      // 1. Pre-warm 1 real V2 Groth16 CreateShieldedSession ticket in background worker_thread!
      const [preProvedTicket] = await manager.warmupPool(1);
      expect(preProvedTicket).toBeDefined();
      expect(manager.readyTicketCount).toBe(1);
      expect(preProvedTicket!.proofResult.proof.length).toBe(128);
      expect(preProvedTicket!.proofResult.publicSignals).toHaveLength(10);
      expect(preProvedTicket!.proofResult.publicSignals[8]).toBe(
        String(SHIELD_V2_ACTION_KIND.CREATE_SESSION),
      );
      expect(preProvedTicket!.changeNote.amount).toBe(5_000_000n - 2_150_000n); // 2,850,000 change

      // Cryptographically verify the real V2 Groth16 proof against shield_joinsplit_v2_vk.json via snarkjs!
      if (existsSync(V2_VK_JSON_PATH)) {
        const verifyScript = `
          import fs from 'node:fs';
          import * as snarkjs from 'snarkjs';
          const vk = JSON.parse(fs.readFileSync(${JSON.stringify(V2_VK_JSON_PATH)}, 'utf8'));
          const pub = ${JSON.stringify(preProvedTicket!.proofResult.publicSignals)};
          const proof = ${JSON.stringify(preProvedTicket!.proofResult.rawProof)};
          const ok = await snarkjs.groth16.verify(vk, pub, proof);
          await globalThis.curve_bn128?.terminate?.();
          if (!ok) process.exit(2);
        `;
        execFileSync(process.execPath, ['--input-type=module', '-e', verifyScript], {
          cwd: resolve(REPO_ROOT, 'circuits/shield'),
          stdio: 'pipe',
        });
      }

      // 2. Measure foreground acquireSession(): 0ms Groth16 proving wait, <5ms ticket checkout + relay!
      const tFg0 = performance.now();
      const acquired = await manager.acquireSession();
      const totalForegroundMs = performance.now() - tFg0;
      console.log(
        `[ShieldedSessionManager Metrics] backgroundProveMs=${acquired.metrics.backgroundProveMs}ms, foregroundProveMs=${acquired.metrics.foregroundProveMs}ms, checkoutAndRelayMs=${acquired.metrics.checkoutAndRelayMs}ms (exact=${totalForegroundMs.toFixed(2)}ms)`,
      );

      expect(acquired.metrics.usedPreProvedTicket).toBe(true);
      expect(acquired.metrics.regeneratedStaleTicket).toBe(false);
      expect(acquired.metrics.foregroundProveMs).toBe(0);
      expect(acquired.metrics.checkoutAndRelayMs).toBeLessThan(5);
      expect(totalForegroundMs).toBeLessThan(5);
      expect(relayedCalls).toBe(1);
      expect(capturedRelayParams).toBeDefined();

      // Verify owner possession proof signature bound in the relayed message
      expect(
        verifyIsolatedSessionOwnerProof(
          {
            chainId,
            ownerPubkey: acquired.ticket.ownerKey.compressedPublicKey,
            funder: { kind: 'SHIELD_POOL' },
            refundTarget: {
              kind: 'SHIELD_NOTE',
              noteCommitment: hash32Text(acquired.ticket.refundTarget.ownerBinding),
            },
            initialBuilder,
            initialDeposit: '2000000',
            adminReserve: '100000',
            sessionKey: acquired.ticket.sessionKeyGrant,
          },
          capturedRelayParams!.ownerProofSignature,
        ),
      ).toBe(true);

      // Verify FastInferenceSession is initialized with the unlinkable one-time owner & sessionId
      expect(acquired.sessionId).toBe(acquired.ticket.expectedSessionId);
      expect(acquired.fastSession.sessionId).toBe(acquired.sessionId);
      expect(acquired.fastSession.peekNextOrderSequence).toBe(0n);
      expect(acquired.client.config.userAddress).toBe(acquired.ticket.ownerKey.address);
      expect(acquired.client.config.userAddress).not.toBe(depositAddress);

      // Verify spent note was marked spent on scanner & change note (2,850,000) was automatically tracked!
      // Balance: remaining second 5,000,000 note + 2,850,000 change note = 7,850,000
      expect(scanner.getSpendableBalance()).toBe(7_850_000n);

      // Verify background refill automatically kicked off for poolSize = 1 -> wait for it and test closeAndReshield!
      await manager.warmupPool(1);
      expect(manager.readyTicketCount).toBe(1);

      // 3. Verify closeAndReshield() prepares valid close msg + unlinkable MsgDepositShield reshielding of unused admin_reserve!
      let closedCount = 0;
      const closeRes = await acquired.closeAndReshield({
        estimatedCloseFee: 0n,
        minReshieldAmount: 100_000n,
        ownerChainClient: {
          withdrawSession: async (input) => {
            expect(input).toEqual({ sessionId: acquired.sessionId, close: true });
            closedCount++;
            return { effectiveHeight: 110n, pendingAmount: '2000000', status: 1 };
          },
        },
      });
      expect(closedCount).toBe(1);
      expect(closeRes.ownerAddress).toBe(acquired.ticket.ownerKey.address);
      expect(closeRes.unusedAdminReserve).toBe(100_000n);
      expect(closeRes.closeMsgBytes.length).toBeGreaterThan(20);
      expect(closeRes.reshieldDeposit).toBeDefined();
      expect(closeRes.reshieldDeposit!.depositorAddress).toBe(acquired.ticket.ownerKey.address);
      expect(closeRes.reshieldDeposit!.amount).toBe(100_000n);
      const decryptedReshield = tryDecryptShieldMemo(vk, closeRes.reshieldDeposit!.encryptedMemo);
      expect(decryptedReshield?.amount).toBe(100_000n);
      expect(decryptedReshield?.noteKind).toBe(SHIELD_MEMO_NOTE_KIND.DEPOSIT);

      // 4. Advance height past maxAnchorAgeBlocks (100 blocks) -> stale ticket is discarded & regenerated!
      currentChainHeight = 350n;
      const regenerated = await manager.acquireSession();
      expect(regenerated.metrics.regeneratedStaleTicket).toBe(true);
      expect(regenerated.ticket.snapshotHeight).toBe(350n);
    },
    120_000,
  );

  it('refuses to pre-prove tickets with dev zkey artifacts on mainnet chainId (trueopen-1)', async () => {
    const chainId = 'trueopen-1';
    const depositAddress = bech32Addr(0x33);
    const sk = generateShieldSpendSecret();
    const keys = deriveShieldKeys(sk);
    const vk = deriveShieldViewingKey(sk);
    const scanner = new ShieldWalletScanner({ spendSecret: sk, depositAddress, chainId });

    const rho = generateNoteRandomness();
    const cm = deriveNoteCommitment(5_000_000n, deriveOwnerBinding(depositAddress, deriveNoteSecret(keys.pk, rho)));
    scanner.scanLeaves([
      {
        leafIndex: 0n,
        noteCommitment: hash32Text(cm),
        insertedHeight: 10n,
        encryptedMemoBase64: bytesToBase64(
          encryptShieldMemo(vk, { noteKind: SHIELD_MEMO_NOTE_KIND.DEPOSIT, amount: 5_000_000n, rho }),
        ),
      },
    ]);

    const mainnetManager = new ShieldedSessionManager({
      chainId,
      spendSecret: sk,
      depositAddress,
      wasmFile: V2_WASM_PATH,
      zkeyFile: V2_ZKEY_PATH,
      scanner,
      poolSize: 0,
      depositAmount: 1_000_000n,
      adminReserve: 100_000n,
      relayFee: 50_000n,
      relayerAddress: bech32Addr(0x71),
      relayCreateSession: async () => ({ sessionId: `0x${'11'.repeat(32)}` }),
    });

    await expect(mainnetManager.prepareNextSessionInBackground()).rejects.toThrowError(
      expect.objectContaining({
        family: 'SDK_LOCAL',
        code: SHIELD_DEV_ARTIFACT_FORBIDDEN,
      }),
    );
  });
});
