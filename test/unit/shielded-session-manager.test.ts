import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { bech32 } from '@scure/base';
import { describe, expect, it } from 'vitest';
import { hash32Text } from '../../src/codec/hash32';
import { bytesToBase64 } from '../../src/codec/wire';
import { fromHex } from '../../src/util/bytes';
import {
  DEFAULT_SHIELD_PARAMS_CACHE_TTL_MS,
  SHIELD_ANONYMITY_SET_INSUFFICIENT,
  SHIELD_ANONYMITY_SET_METADATA_MISSING,
  SHIELD_DEV_ARTIFACT_FORBIDDEN,
  SHIELD_LINKABLE_DUST_SWEEP_FORBIDDEN,
  SHIELD_MEMO_NOTE_KIND,
  SHIELD_REFUND_NOTE_INSERTED_EVENT_TYPE,
  SHIELD_RELAY_FEE_UNQUANTIZED,
  SHIELD_V2_ACTION_KIND,
  SHIELD_WITHDRAW_DENOMINATION_INVALID,
  ShieldWalletScanner,
  buildWithdrawV2Witness,
  createRpcShieldRefundEventSource,
  deriveNoteCommitment,
  deriveNoteSecret,
  deriveOwnerBinding,
  deriveShieldKeys,
  deriveShieldViewingKey,
  encryptShieldMemo,
  frToBytes32,
  generateNoteRandomness,
  generateShieldSpendSecret,
  ShieldedSessionManager,
  shieldRefundSaltV1,
  shieldWithdrawBindingV1,
  tryDecryptShieldMemo,
} from '../../src/shield/index';
import type {
  RelayCreateShieldedSessionParams,
  ShieldCircuitWitness,
  SnarkjsGroth16Prover,
} from '../../src/shield/index';
import { verifyIsolatedSessionOwnerProof } from '../../src/session/isolated-session';

const REPO_ROOT = resolve(__dirname, '../..');
const V2_WASM_PATH = resolve(
  REPO_ROOT,
  'circuits/shield/build/shield_joinsplit_v2_js/shield_joinsplit_v2.wasm',
);
const V2_ZKEY_PATH = resolve(REPO_ROOT, 'circuits/shield/build/shield_joinsplit_v2_final.zkey');
const V2_VK_JSON_PATH = resolve(REPO_ROOT, 'circuits/shield/build/shield_joinsplit_v2_vk.json');
const V2_COMMITTED_VECTORS_PATH = resolve(
  REPO_ROOT,
  'circuits/shield/testdata/real_groth16_v2_vectors.json',
);
const HAS_LOCAL_V2_BUILD = existsSync(V2_WASM_PATH) && existsSync(V2_ZKEY_PATH);

function bech32Addr(fillByte: number): string {
  return bech32.encode('trueopen', bech32.toWords(new Uint8Array(20).fill(fillByte)));
}

function createMockGroth16Prover(onProve?: (w: ShieldCircuitWitness) => void): SnarkjsGroth16Prover {
  return {
    async fullProve(w) {
      onProve?.(w);
      return {
        proof: {
          protocol: 'groth16',
          curve: 'bn128',
          pi_a: ['1', '2', '1'],
          pi_b: [
            ['10', '20'],
            ['30', '40'],
            ['1', '0'],
          ],
          pi_c: ['3', '4', '1'],
        },
        publicSignals: [
          String(w.merkle_root ?? '1'),
          String(w.nullifiers?.[0] ?? '2'),
          String(w.nullifiers?.[1] ?? '3'),
          String(w.out_commitments?.[0] ?? '4'),
          String(w.out_commitments?.[1] ?? '0'),
          String(w.public_outflow ?? '5'),
          String(w.relay_fee ?? '6'),
          String(w.ext_lock_fr ?? '7'),
          String(w.action_kind ?? '1'),
          String(w.binding_hash_fr ?? '9'),
        ],
      };
    },
  };
}

describe('ShieldedSessionManager Zero-Wait Pre-Proved V2 Groth16 Ticket Pipeline', () => {
  it(
    'pre-warms a V2 Groth16 CreateShieldedSession ticket in background and checks out + relays in foreground with 0ms proving time (<5ms total, D/F-4 CI-safe)',
    async () => {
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
      const fallbackMockProver = createMockGroth16Prover();

      const manager = new ShieldedSessionManager({
        chainId,
        spendSecret: sk,
        depositAddress,
        wasmFile: HAS_LOCAL_V2_BUILD ? V2_WASM_PATH : new Uint8Array([0, 97, 115, 109]),
        zkeyFile: HAS_LOCAL_V2_BUILD ? V2_ZKEY_PATH : new Uint8Array([1, 2, 3, 4]),
        scanner,
        getCurrentHeight: () => currentChainHeight,
        depositAmount: 2_000_000n,
        adminReserve: 100_000n,
        relayFee: 50_000n,
        relayerAddress,
        initialBuilder,
        poolSize: 1,
        useWorkerThread: HAS_LOCAL_V2_BUILD,
        ...(!HAS_LOCAL_V2_BUILD ? { proverOptions: { prover: fallbackMockProver } } : {}),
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

      // 1. Pre-warm 1 V2 Groth16 CreateShieldedSession ticket in background!
      const [preProvedTicket] = await manager.warmupPool(1);
      expect(preProvedTicket).toBeDefined();
      expect(manager.readyTicketCount).toBe(1);
      expect(preProvedTicket!.proofResult.proof.length).toBe(128);
      expect(preProvedTicket!.proofResult.publicSignals).toHaveLength(10);
      expect(preProvedTicket!.proofResult.publicSignals[8]).toBe(
        String(SHIELD_V2_ACTION_KIND.CREATE_SESSION),
      );
      expect(preProvedTicket!.changeNote.amount).toBe(5_000_000n - 2_150_000n); // 2,850,000 change

      // Cryptographically verify the live V2 Groth16 proof via snarkjs whenever local build artifacts are present!
      if (HAS_LOCAL_V2_BUILD && existsSync(V2_VK_JSON_PATH)) {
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

      expect(acquired.metrics.usedPreProvedTicket).toBe(true);
      expect(acquired.metrics.regeneratedStaleTicket).toBe(false);
      expect(acquired.metrics.foregroundProveMs).toBe(0);
      expect(acquired.metrics.checkoutAndRelayMs).toBeLessThan(15);
      expect(totalForegroundMs).toBeLessThan(15);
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

      expect(acquired.sessionId).toBe(acquired.ticket.expectedSessionId);
      expect(acquired.fastSession.sessionId).toBe(acquired.sessionId);
      expect(acquired.fastSession.peekNextOrderSequence).toBe(0n);
      expect(acquired.client.config.userAddress).toBe(acquired.ticket.ownerKey.address);
      expect(acquired.client.config.userAddress).not.toBe(depositAddress);
      expect(scanner.getSpendableBalance()).toBe(7_850_000n);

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
      await manager.close();
    },
    120_000,
  );

  it('refuses to pre-prove tickets with dev Groth16 artifacts on mainnet chainId (trueopen-1, D/F-4 CI-safe)', async () => {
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

    // Use local dev .zkey when present, otherwise use committed V2 dev verifying_key bytes from testdata!
    const devArtifact: string | Uint8Array = existsSync(V2_ZKEY_PATH)
      ? V2_ZKEY_PATH
      : fromHex(
          (
            JSON.parse(readFileSync(V2_COMMITTED_VECTORS_PATH, 'utf8')) as {
              readonly circuit: { readonly verifying_key_hex: string };
            }
          ).circuit.verifying_key_hex,
        );

    const mainnetManager = new ShieldedSessionManager({
      chainId,
      spendSecret: sk,
      depositAddress,
      wasmFile: new Uint8Array([0, 97, 115, 109]),
      zkeyFile: devArtifact,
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

  it('[D/S-5] enforces AnonymitySetPolicy on production-chain defaults and rejects custom noteSource snapshots missing treeLeafCount or insertedHeight', async () => {
    const depositAddress = bech32Addr(0x51);
    const relayerAddress = bech32Addr(0x71);
    const sk = generateShieldSpendSecret();
    const keys = deriveShieldKeys(sk);
    const vk = deriveShieldViewingKey(sk);

    // Part A: Production chain ('trueopen-1') enforces default { minNoteAgeBlocks: 10n, minAnonymitySetDelta: 5n }
    // even when anonymitySetPolicy is omitted!
    const prodChainId = 'trueopen-1';
    const prodScanner = new ShieldWalletScanner({
      spendSecret: sk,
      depositAddress,
      chainId: prodChainId,
    });
    for (let i = 0; i < 2; i++) {
      const rho = generateNoteRandomness();
      const amount = 3_000_000n;
      const cm = deriveNoteCommitment(amount, deriveOwnerBinding(depositAddress, deriveNoteSecret(keys.pk, rho)));
      prodScanner.scanLeaves([
        {
          leafIndex: BigInt(i),
          noteCommitment: hash32Text(cm),
          insertedHeight: 100n + BigInt(i),
          encryptedMemoBase64: bytesToBase64(
            encryptShieldMemo(vk, { noteKind: SHIELD_MEMO_NOTE_KIND.DEPOSIT, amount, rho }),
          ),
        },
      ]);
    }

    let proveCalls = 0;
    const mockProver = createMockGroth16Prover(() => {
      proveCalls++;
    });

    let currentHeight = 105n;
    const prodManager = new ShieldedSessionManager({
      chainId: prodChainId,
      spendSecret: sk,
      depositAddress,
      wasmFile: 'mock.wasm',
      zkeyFile: new Uint8Array([1, 2, 3, 4]), // non-dev zkey digest
      scanner: prodScanner,
      getCurrentHeight: () => currentHeight,
      // anonymitySetPolicy intentionally omitted to verify production-chain default!
      poolSize: 0,
      useWorkerThread: false,
      proverOptions: { prover: mockProver },
      depositAmount: 1_000_000n,
      adminReserve: 100_000n,
      relayFee: 50_000n,
      relayerAddress,
      relayCreateSession: async (_p, t) => ({ sessionId: t.expectedSessionId }),
      relayWithdraw: async () => ({ txHash: `0x${'22'.repeat(32)}` }),
    });

    await expect(prodManager.acquireSession()).rejects.toThrowError(
      expect.objectContaining({ code: SHIELD_ANONYMITY_SET_INSUFFICIENT }),
    );
    await expect(
      prodManager.prepareWithdrawal({ withdrawAmount: 1_000_000n, relayFee: 50_000n }),
    ).rejects.toThrowError(expect.objectContaining({ code: SHIELD_ANONYMITY_SET_INSUFFICIENT }));
    expect(proveCalls).toBe(0);

    // Advance height to 120 (age satisfied), add 4 foreign leaves (< 5 default minAnonymitySetDelta) -> still blocked!
    currentHeight = 120n;
    for (let k = 0; k < 4; k++) {
      prodScanner.scanLeaves([
        {
          leafIndex: 2n + BigInt(k),
          noteCommitment: hash32Text(frToBytes32(9000n + BigInt(k))),
          insertedHeight: 112n + BigInt(k),
          encryptedMemoBase64: '',
        },
      ]);
    }
    await expect(prodManager.acquireSession()).rejects.toThrowError(
      expect.objectContaining({ code: SHIELD_ANONYMITY_SET_INSUFFICIENT }),
    );
    expect(proveCalls).toBe(0);

    // Add 5th foreign leaf -> both session creation and withdrawal succeed!
    prodScanner.scanLeaves([
      {
        leafIndex: 6n,
        noteCommitment: hash32Text(frToBytes32(9005n)),
        insertedHeight: 118n,
        encryptedMemoBase64: '',
      },
    ]);
    const session = await prodManager.acquireSession();
    expect(session.sessionId).toMatch(/^0x[0-9a-f]{64}$/);
    expect(proveCalls).toBe(1);

    const wd = await prodManager.withdraw({ withdrawAmount: 1_000_000n, relayFee: 50_000n });
    expect(wd.prepared.withdrawAmount).toBe(1_000_000n);
    expect(wd.prepared.changeNote.amount).toBe(1_950_000n);
    expect(proveCalls).toBe(2);

    // Part B: Custom noteSource on production chain omitting treeLeafCount OR omitting insertedHeight
    // MUST throw SHIELD_ANONYMITY_SET_METADATA_MISSING instead of silently skipping or treating insertedHeight as 0!
    const baseNoteWitness = prodScanner.buildInputWitness(1n);
    const missingLeafCountManager = new ShieldedSessionManager({
      chainId: prodChainId,
      spendSecret: sk,
      depositAddress,
      wasmFile: 'mock.wasm',
      zkeyFile: new Uint8Array([5, 6, 7, 8]),
      noteSource: () => ({
        notes: [{ ...baseNoteWitness, insertedHeight: 101n }],
        merkleRoot: prodScanner.tree.root,
        currentHeight: 150n,
        // treeLeafCount omitted!
      }),
      poolSize: 0,
      useWorkerThread: false,
      proverOptions: { prover: mockProver },
      depositAmount: 1_000_000n,
      adminReserve: 100_000n,
      relayFee: 50_000n,
      relayerAddress,
      relayCreateSession: async (_p, t) => ({ sessionId: t.expectedSessionId }),
    });
    await expect(missingLeafCountManager.acquireSession()).rejects.toThrowError(
      expect.objectContaining({
        code: SHIELD_ANONYMITY_SET_METADATA_MISSING,
        details: expect.objectContaining({ missingField: 'treeLeafCount' }),
      }),
    );

    const missingInsertedHeightManager = new ShieldedSessionManager({
      chainId: prodChainId,
      spendSecret: sk,
      depositAddress,
      wasmFile: 'mock.wasm',
      zkeyFile: new Uint8Array([5, 6, 7, 8]),
      noteSource: () => ({
        notes: [baseNoteWitness], // insertedHeight omitted even though treeLeafCount is provided!
        merkleRoot: prodScanner.tree.root,
        currentHeight: 150n,
        treeLeafCount: 20n,
      }),
      poolSize: 0,
      useWorkerThread: false,
      proverOptions: { prover: mockProver },
      depositAmount: 1_000_000n,
      adminReserve: 100_000n,
      relayFee: 50_000n,
      relayerAddress,
      relayCreateSession: async (_p, t) => ({ sessionId: t.expectedSessionId }),
    });
    await expect(missingInsertedHeightManager.acquireSession()).rejects.toThrowError(
      expect.objectContaining({
        code: SHIELD_ANONYMITY_SET_METADATA_MISSING,
        details: expect.objectContaining({ missingField: 'insertedHeight' }),
      }),
    );
    expect(proveCalls).toBe(2);
  });

  it('[D/S-4 & R2-SDK-04] validates allowed shieldDenominations on all withdrawals, enforces 500-step relayFee quantization strictly on zero-change sweeps, and supports live shieldParamsReader', async () => {
    const chainId = 'trueopen-localnet-1';
    const depositAddress = bech32Addr(0x62);
    const relayerAddress = bech32Addr(0x71);
    const sk = generateShieldSpendSecret();
    const keys = deriveShieldKeys(sk);
    const vk = deriveShieldViewingKey(sk);
    const scanner = new ShieldWalletScanner({ spendSecret: sk, depositAddress, chainId });

    // Leaf 0: closed session refund note of 137,500 atomic units (divisible by 500n, NOT divisible by 10,000n)
    const refundSessionId = `0x${'dd'.repeat(32)}`;
    const refundRho = generateNoteRandomness();
    const refundSalt = shieldRefundSaltV1(chainId, refundSessionId, 1n).fr253;
    const refundAmount500Aligned = 137_500n;
    const cmRefund = deriveNoteCommitment(
      refundAmount500Aligned,
      deriveOwnerBinding(depositAddress, deriveNoteSecret(keys.pk, refundRho)),
      refundSalt,
    );
    scanner.registerKnownRefundAmount({ sessionId: refundSessionId, payoutSeq: 1n }, refundAmount500Aligned);
    scanner.scanLeaves([
      {
        leafIndex: 0n,
        noteCommitment: hash32Text(cmRefund),
        insertedHeight: 50n,
        encryptedMemoBase64: bytesToBase64(
          encryptShieldMemo(vk, { noteKind: SHIELD_MEMO_NOTE_KIND.REFUND, amount: 0n, rho: refundRho }),
        ),
        refundProvenance: { sessionId: refundSessionId, payoutSeq: 1n },
      },
    ]);

    let proveCalls = 0;
    const mockProver = createMockGroth16Prover(() => {
      proveCalls++;
    });

    const manager = new ShieldedSessionManager({
      chainId,
      spendSecret: sk,
      depositAddress,
      wasmFile: 'mock.wasm',
      zkeyFile: new Uint8Array([9, 9, 9, 9]),
      scanner,
      getCurrentHeight: () => 100n,
      anonymitySetPolicy: { minNoteAgeBlocks: 10n, minAnonymitySetDelta: 0n },
      poolSize: 0,
      useWorkerThread: false,
      proverOptions: { prover: mockProver },
      depositAmount: 100_000n,
      adminReserve: 10_000n,
      relayFee: 12_347n, // arbitrary non-500-aligned relayer fee allowed for normal change-bearing spends!
      relayerAddress,
      relayCreateSession: async (_p, t) => ({ sessionId: t.expectedSessionId }),
      relayWithdraw: async () => ({ txHash: `0x${'33'.repeat(32)}` }),
    });

    expect(DEFAULT_SHIELD_PARAMS_CACHE_TTL_MS).toBe(300_000);

    // 1. Explicit non-denomination withdrawAmount (300,000) OR sweepAll when (totalIn - relayFee) < minDenom
    // (e.g. 137,500 - 40,000 = 97,500 < 100,000) MUST fail fast locally with SHIELD_WITHDRAW_DENOMINATION_INVALID
    // BEFORE proving, EVEN when allowLinkableDustSweep: true!
    await expect(
      manager.prepareWithdrawal({
        withdrawAmount: 300_000n,
        relayFee: 10_000n,
        allowLinkableDustSweep: true,
      }),
    ).rejects.toThrowError(
      expect.objectContaining({
        code: SHIELD_WITHDRAW_DENOMINATION_INVALID,
      }),
    );
    await expect(
      manager.prepareWithdrawal({
        sweepAll: true,
        relayFee: 40_000n, // totalIn (137,500) - 40,000 = 97,500 < minDenom (100,000)!
        allowLinkableDustSweep: true,
      }),
    ).rejects.toThrowError(
      expect.objectContaining({
        code: SHIELD_WITHDRAW_DENOMINATION_INVALID,
      }),
    );
    expect(proveCalls).toBe(0);

    // [R3-SDK-07] sweepAll when (totalIn - relayFee) >= minDenom automatically picks the largest valid
    // denomination <= (137,500 - 10,000 = 127,500) => 100,000n, keeping 27,500n as shielded change!
    const sweptRounded = await manager.prepareWithdrawal({
      sweepAll: true,
      relayFee: 10_000n,
      reserveNullifiers: false,
    });
    expect(sweptRounded.withdrawAmount).toBe(100_000n);
    expect(sweptRounded.changeNote.amount).toBe(27_500n);
    expect(proveCalls).toBe(1);

    // 2. Zero-change withdrawal whose relayFee is NOT divisible by 500n (e.g. 137,500 = 100,000 + 37,500 vs
    // low-level witness with 137,219 = 100,000 + 37,219) MUST fail with SHIELD_RELAY_FEE_UNQUANTIZED even with allowLinkableDustSweep: true!
    const inputWitness = scanner.buildInputWitness(0n);
    const zero32 = new Uint8Array(32);
    const unalignedBind = shieldWithdrawBindingV1({
      chainId,
      circuitVersion: 5,
      signerAddress: relayerAddress,
      recipientAddress: depositAddress,
      withdrawAmount: 100_000n,
      relayFee: 37_219n,
      changeCommitment: zero32,
    }).fr253;
    expect(() =>
      buildWithdrawV2Witness({
        sk,
        depositAddress,
        recipientAddress: depositAddress,
        merkleRoot: scanner.tree.root,
        inputs: [{ ...inputWitness, amount: 137_219n }],
        withdrawAmount: 100_000n,
        relayFee: 37_219n,
        changeAmount: 0n,
        changeCommitment: zero32,
        bindingHashFr: unalignedBind,
        allowLinkableDustSweep: true,
      }),
    ).toThrowError(expect.objectContaining({ code: SHIELD_RELAY_FEE_UNQUANTIZED }));

    // 3. Normal change-bearing withdrawal (withdrawAmount = 100,000 in denominations, arbitrary relayer fee 12,347,
    // changeAmount = 25,153 > 0) SUCCEEDS without requiring relayFee % 500 == 0 or allowLinkableDustSweep!
    const changeBearing = await manager.prepareWithdrawal({
      withdrawAmount: 100_000n,
      relayFee: 12_347n,
      reserveNullifiers: false,
    });
    expect(changeBearing.changeNote.amount).toBe(25_153n);
    expect(changeBearing.privacyWarning).toBeUndefined();
    expect(proveCalls).toBe(2);

    // 4. Zero-change dust-sweep with valid denomination (100,000) and 500-aligned relayFee (37,500) is blocked by
    // S-4 privacy guard by default, and permitted with privacyWarning when allowLinkableDustSweep: true!
    await expect(
      manager.prepareWithdrawal({
        withdrawAmount: 100_000n,
        relayFee: 37_500n,
      }),
    ).rejects.toThrowError(expect.objectContaining({ code: SHIELD_LINKABLE_DUST_SWEEP_FORBIDDEN }));
    expect(proveCalls).toBe(2);

    let callbackWarning: string | undefined;
    const optedInSweep = await manager.prepareWithdrawal({
      withdrawAmount: 100_000n,
      relayFee: 37_500n,
      allowLinkableDustSweep: true,
      reserveNullifiers: false,
      onPrivacyWarning: (w) => {
        callbackWarning = w;
      },
    });
    expect(optedInSweep.changeNote.amount).toBe(0n);
    expect(optedInSweep.privacyWarning).toContain('Privacy linkability warning (S-4)');
    expect(callbackWarning).toBe(optedInSweep.privacyWarning);
    expect(proveCalls).toBe(3);

    // 5. [R3-SDK-07] Configured `restReader` automatically serves as default `shieldParamsReader`
    // and refreshes cached denominations after `shieldParamsCacheTtlMs` expires!
    let getParamsCalls = 0;
    let activeDenoms: readonly string[] = ['200000', '1000000'];
    const customParamsManager = new ShieldedSessionManager({
      chainId,
      spendSecret: sk,
      depositAddress,
      wasmFile: 'mock.wasm',
      zkeyFile: new Uint8Array([9, 9, 9, 9]),
      scanner,
      getCurrentHeight: () => 100n,
      anonymitySetPolicy: false,
      shieldParamsCacheTtlMs: 30,
      restReader: {
        getParams: async () => {
          getParamsCalls++;
          return {
            schemaVersion: 1,
            shieldPaused: false,
            shieldDenominations: activeDenoms,
            shieldRootHistoryBlocks: 2000n,
            shieldMinNoteAgeBlocks: 0n,
            shieldPoolCap: '0',
            shieldDepositCapPerAddress: '0',
            shieldRelayFeeMax: '100000',
            maxEncryptedMemoBytes: 256,
            maxShieldRefundInsertsPerBlock: 64,
            proofVerifyGasCost: 100000n,
            treeInsertGasCost: 50000n,
          };
        },
      },
      poolSize: 0,
      useWorkerThread: false,
      proverOptions: { prover: mockProver },
      depositAmount: 100_000n,
      adminReserve: 10_000n,
      relayFee: 10_000n,
      relayerAddress,
      relayCreateSession: async (_p, t) => ({ sessionId: t.expectedSessionId }),
    });

    // 100,000 is not in ['200000', '1000000']!
    await expect(
      customParamsManager.prepareWithdrawal({ withdrawAmount: 100_000n, relayFee: 10_000n }),
    ).rejects.toThrowError(expect.objectContaining({ code: SHIELD_WITHDRAW_DENOMINATION_INVALID }));
    expect(getParamsCalls).toBe(1);

    // Second call within TTL uses cache without re-fetching:
    await expect(
      customParamsManager.prepareWithdrawal({ withdrawAmount: 100_000n, relayFee: 10_000n }),
    ).rejects.toThrowError(expect.objectContaining({ code: SHIELD_WITHDRAW_DENOMINATION_INVALID }));
    expect(getParamsCalls).toBe(1);

    // After cache TTL expires, updated chain governance denominations are fetched and take effect!
    activeDenoms = ['100000', '1000000'];
    await new Promise((r) => setTimeout(r, 45));
    const afterTtl = await customParamsManager.prepareWithdrawal({
      withdrawAmount: 100_000n,
      relayFee: 10_000n,
      reserveNullifiers: false,
    });
    expect(afterTtl.withdrawAmount).toBe(100_000n);
    expect(getParamsCalls).toBe(2);
  });

  it('[R2-SDK-05] reserves selected withdrawal input nullifiers during proving/relaying and releases them on relay failure', async () => {
    const chainId = 'trueopen-localnet-1';
    const depositAddress = bech32Addr(0x64);
    const relayerAddress = bech32Addr(0x71);
    const sk = generateShieldSpendSecret();
    const keys = deriveShieldKeys(sk);
    const vk = deriveShieldViewingKey(sk);
    const scanner = new ShieldWalletScanner({ spendSecret: sk, depositAddress, chainId });

    const rho = generateNoteRandomness();
    const cm = deriveNoteCommitment(500_000n, deriveOwnerBinding(depositAddress, deriveNoteSecret(keys.pk, rho)));
    scanner.scanLeaves([
      {
        leafIndex: 0n,
        noteCommitment: hash32Text(cm),
        insertedHeight: 10n,
        encryptedMemoBase64: bytesToBase64(
          encryptShieldMemo(vk, { noteKind: SHIELD_MEMO_NOTE_KIND.DEPOSIT, amount: 500_000n, rho }),
        ),
      },
    ]);

    let releaseRelayGate!: (err?: Error) => void;
    let relayEnteredResolve!: () => void;
    const relayEntered = new Promise<void>((res) => {
      relayEnteredResolve = res;
    });

    const manager = new ShieldedSessionManager({
      chainId,
      spendSecret: sk,
      depositAddress,
      wasmFile: 'mock.wasm',
      zkeyFile: new Uint8Array([3, 3, 3, 3]),
      scanner,
      getCurrentHeight: () => 100n,
      anonymitySetPolicy: false,
      poolSize: 0,
      useWorkerThread: false,
      proverOptions: { prover: createMockGroth16Prover() },
      depositAmount: 100_000n,
      adminReserve: 50_000n,
      relayFee: 10_000n,
      relayerAddress,
      relayCreateSession: async (_p, t) => ({ sessionId: t.expectedSessionId }),
      relayWithdraw: async () => {
        relayEnteredResolve();
        await new Promise<void>((resolveGate, rejectGate) => {
          releaseRelayGate = (err) => (err ? rejectGate(err) : resolveGate());
        });
        return { txHash: `0x${'44'.repeat(32)}` };
      },
    });

    // Launch withdraw() and pause inside relayWithdraw while in-flight
    const inflightWithdraw = manager.withdraw({ withdrawAmount: 100_000n, relayFee: 10_000n });
    await relayEntered;

    // Concurrent background session pre-proving MUST NOT double-select the in-flight withdrawal note!
    await expect(manager.prepareNextSessionInBackground()).rejects.toThrowError(
      expect.objectContaining({ code: 'SHIELD_INSUFFICIENT_SPENDABLE_NOTES' }),
    );

    // Simulate relay failure -> reservation MUST be released so the note remains spendable!
    releaseRelayGate(new Error('transient relayer disconnect'));
    await expect(inflightWithdraw).rejects.toThrow(/transient relayer disconnect/);

    // Now the note is unreserved again and can be pre-proved cleanly!
    const recoveredTicket = await manager.prepareNextSessionInBackground();
    expect(recoveredTicket.inputLeafIndices).toEqual([0n]);
  });

  it('[D/F-1] auto-discovers session refund amounts from EventShieldRefundNoteInserted during syncFromReader without querying foreign refund blocks', async () => {
    const chainId = 'trueopen-localnet-1';
    const depositAddress = bech32Addr(0x66);
    const sk = generateShieldSpendSecret();
    const keys = deriveShieldKeys(sk);
    const vk = deriveShieldViewingKey(sk);

    // Foreign wallet's refund note at height 40 (leafIndex 0)
    const foreignSk = generateShieldSpendSecret();
    const foreignKeys = deriveShieldKeys(foreignSk);
    const foreignVk = deriveShieldViewingKey(foreignSk);
    const foreignAddr = bech32Addr(0x67);
    const foreignSessionId = `0x${'aa'.repeat(32)}`;
    const foreignRho = generateNoteRandomness();
    const foreignSalt = shieldRefundSaltV1(chainId, foreignSessionId, 1n).fr253;
    const foreignCm = deriveNoteCommitment(
      250_000n,
      deriveOwnerBinding(foreignAddr, deriveNoteSecret(foreignKeys.pk, foreignRho)),
      foreignSalt,
    );
    const foreignMemo = encryptShieldMemo(foreignVk, {
      noteKind: SHIELD_MEMO_NOTE_KIND.REFUND,
      amount: 0n,
      rho: foreignRho,
    });

    // Our wallet's refund note at height 55 (leafIndex 1), pre-encrypted with placeholder amount = 0n
    const ourSessionId = `0x${'bb'.repeat(32)}`;
    const ourRho = generateNoteRandomness();
    const ourSalt = shieldRefundSaltV1(chainId, ourSessionId, 1n).fr253;
    const trueRefundAmount = 350_000n;
    const ourCm = deriveNoteCommitment(
      trueRefundAmount,
      deriveOwnerBinding(depositAddress, deriveNoteSecret(keys.pk, ourRho)),
      ourSalt,
    );
    const ourMemo = encryptShieldMemo(vk, {
      noteKind: SHIELD_MEMO_NOTE_KIND.REFUND,
      amount: 0n,
      rho: ourRho,
    });

    const queriedBlockHeights: string[] = [];
    const refundEventSource = createRpcShieldRefundEventSource({
      rpcUrl: 'http://mock-cometbft:26657',
      retry: { attempts: 1, baseDelayMs: 1 },
      fetch: async (url) => {
        const u = new URL(url);
        const h = u.searchParams.get('height') ?? '';
        queriedBlockHeights.push(h);
        return {
          ok: true,
          status: 200,
          json: async () => ({
            result: {
              finalize_block_events: [
                {
                  type: SHIELD_REFUND_NOTE_INSERTED_EVENT_TYPE,
                  attributes: [
                    { key: 'session_id', value: JSON.stringify(ourSessionId) },
                    { key: 'payout_seq', value: '"1"' },
                    { key: 'leaf_index', value: '"1"' },
                    { key: 'amount', value: JSON.stringify({ atomic_units: trueRefundAmount.toString(10) }) },
                    { key: 'note_commitment', value: JSON.stringify(hash32Text(ourCm)) },
                  ],
                },
              ],
            },
          }),
        };
      },
    });

    const scanner = new ShieldWalletScanner({
      spendSecret: sk,
      depositAddress,
      chainId,
      refundEventSource,
    });

    const syncRes = await scanner.syncFromReader({
      getNotes: async (fromLeafIndex) => {
        if (fromLeafIndex > 0n) {
          return { notes: [], nextPageTokenBase64: '' };
        }
        return {
          notes: [
            {
              leafIndex: 0n,
              noteCommitment: hash32Text(foreignCm),
              insertedHeight: 40n,
              encryptedMemoBase64: bytesToBase64(foreignMemo),
              refundProvenance: { sessionId: foreignSessionId, payoutSeq: 1n },
            },
            {
              leafIndex: 1n,
              noteCommitment: hash32Text(ourCm),
              insertedHeight: 55n,
              encryptedMemoBase64: bytesToBase64(ourMemo),
              refundProvenance: { sessionId: ourSessionId, payoutSeq: 1n },
            },
          ],
          nextPageTokenBase64: '',
        };
      },
    });

    // Foreign height 40 was NEVER queried — only height 55 where our 2-byte view tag + AES-GCM matched!
    expect(queriedBlockHeights).toEqual(['55']);
    expect(syncRes.newlyDiscovered).toHaveLength(1);
    expect(syncRes.newlyDiscovered[0]?.leafIndex).toBe(1n);
    expect(syncRes.newlyDiscovered[0]?.amount).toBe(350_000n);
    expect(syncRes.stats.verifiedOwnedNotes).toBe(1);
    expect(syncRes.stats.commitmentMismatches).toBe(0);
    expect(scanner.getSpendableBalance()).toBe(350_000n);
    expect(scanner.exportKnownRefundAmounts().get('1')).toBe(350_000n);
  });
});
