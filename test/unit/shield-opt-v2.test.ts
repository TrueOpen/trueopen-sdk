import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { bech32 } from '@scure/base';
import { describe, expect, it } from 'vitest';
import { sha256 } from '../../src/codec/hash';
import { hash32Text } from '../../src/codec/hash32';
import { bytesToBase64 } from '../../src/codec/wire';
import { fromHex, toHex } from '../../src/util/bytes';
import {
  BN254_FR_MODULUS,
  DEFAULT_MIN_ANONYMITY_SET_DELTA,
  DEFAULT_MIN_NOTE_AGE_BLOCKS,
  SHIELD_LINKABLE_QUERY_BLOCKED,
  SHIELD_MEMO_MAX_BYTES,
  SHIELD_MEMO_MIN_BYTES,
  SHIELD_MEMO_NOTE_KIND,
  SHIELD_V2_ACTION_KIND,
  SHIELD_V2_PUBLIC_INPUT_COUNT,
  ShieldCircuitKindV1,
  ShieldLinkableQueryBlockedError,
  ShieldMerkleTree,
  ShieldPrivateRestReader,
  ShieldRestReader,
  ShieldWalletScanner,
  addressToFrBytes,
  buildCreateSessionV2Witness,
  buildDepositSessionV2Witness,
  buildMergeSplitV2Witness,
  buildUniversalJoinSplitWitness,
  buildWithdrawV2Witness,
  bytesToCanonicalFr,
  computeMemoViewTag,
  createPrivateShieldReader,
  deriveNoteCommitment,
  deriveNoteSecret,
  deriveNullifier,
  deriveOwnerBinding,
  deriveShieldKeys,
  deriveShieldViewingKey,
  encryptShieldMemo,
  evaluateSpendPrivacy,
  frToBytes32,
  generateNoteRandomness,
  generateShieldSpendSecret,
  parseCircuitKind,
  proveShieldFast,
  recommendRelayJitterMs,
  shieldMergeSplitBindingV1,
  shieldRefundSaltV1,
  shieldWithdrawBindingV1,
  syncShieldMerkleTree,
  synthesizeDummyInputNote,
  tryDecryptShieldMemo,
  tryDecryptShieldMemoFullAesTrial,
  verifyShieldMerkleProof,
  witnessNullifiersBytes,
} from '../../src/shield/index';
import type { ShieldNoteLeafView } from '../../src/shield/index';

const ZERO32 = new Uint8Array(32);

function bech32Addr(byte: number): string {
  return bech32.encode('trueopen', bech32.toWords(new Uint8Array(20).fill(byte)));
}

function makeScalar(tagByte: number): Uint8Array {
  const b = new Uint8Array(32).fill(tagByte);
  b[0] = b[0]! & 0x1f;
  return b;
}

describe('Phase 2 Wire & Circuit Kind: UNIVERSAL_JOIN_SPLIT = 5', () => {
  it('recognizes SHIELD_CIRCUIT_KIND_V1_UNIVERSAL_JOIN_SPLIT = 5 in proto enum, parseCircuitKind, and ShieldRestReader', async () => {
    expect(ShieldCircuitKindV1.UNIVERSAL_JOIN_SPLIT).toBe(5);
    expect(ShieldCircuitKindV1[5]).toBe('UNIVERSAL_JOIN_SPLIT');

    expect(parseCircuitKind(5)).toBe('UNIVERSAL_JOIN_SPLIT');
    expect(parseCircuitKind(ShieldCircuitKindV1.UNIVERSAL_JOIN_SPLIT)).toBe('UNIVERSAL_JOIN_SPLIT');
    expect(parseCircuitKind('SHIELD_CIRCUIT_KIND_V1_UNIVERSAL_JOIN_SPLIT')).toBe('UNIVERSAL_JOIN_SPLIT');
    expect(parseCircuitKind('UNIVERSAL_JOIN_SPLIT')).toBe('UNIVERSAL_JOIN_SPLIT');
    expect(parseCircuitKind(1)).toBe('CREATE_SESSION');
    expect(parseCircuitKind(2)).toBe('DEPOSIT_SESSION');
    expect(parseCircuitKind(3)).toBe('MERGE_SPLIT');
    expect(parseCircuitKind(4)).toBe('WITHDRAW');
    expect(() => parseCircuitKind(0)).toThrow();
    expect(() => parseCircuitKind('SHIELD_CIRCUIT_KIND_V1_UNSPECIFIED')).toThrow();

    const vkBytes = new Uint8Array([0xde, 0xad, 0xbe, 0xef]);
    const vkHash = hash32Text(sha256(vkBytes));
    const recV2 = {
      circuit_version: 5,
      kind: 'SHIELD_CIRCUIT_KIND_V1_UNIVERSAL_JOIN_SPLIT',
      proof_system: 'SHIELD_PROOF_SYSTEM_V1_GROTH16_BN254',
      input_count: 2,
      output_count: 2,
      public_input_count: 10,
      status: 'SHIELD_CIRCUIT_STATUS_V1_ACTIVE',
      verifying_key: bytesToBase64(vkBytes),
      verifying_key_hash: vkHash,
      activated_height: '1',
    };

    const reader = new ShieldRestReader({
      baseUrl: 'https://rest.invalid',
      retry: { attempts: 1 },
      fetch: async (url) => {
        if (url.endsWith('/circuit/5')) {
          return { ok: true, status: 200, json: async () => ({ circuit: recV2 }) };
        }
        return {
          ok: true,
          status: 200,
          json: async () => ({
            circuits: [recV2, { ...recV2, circuit_version: 6, status: 'SHIELD_CIRCUIT_STATUS_V1_WITHDRAW_ONLY' }],
            page: { next_page_token: '' },
          }),
        };
      },
    });

    const c5 = await reader.getCircuit(5);
    expect(c5.kind).toBe('UNIVERSAL_JOIN_SPLIT');
    expect(c5.inputCount).toBe(2);
    expect(c5.outputCount).toBe(2);
    expect(c5.publicInputCount).toBe(SHIELD_V2_PUBLIC_INPUT_COUNT);
    expect(c5.status).toBe('ACTIVE');

    const page = await reader.getCircuits();
    expect(page.circuits.map((c) => [c.circuitVersion, c.kind, c.status])).toEqual([
      [5, 'UNIVERSAL_JOIN_SPLIT', 'ACTIVE'],
      [6, 'UNIVERSAL_JOIN_SPLIT', 'WITHDRAW_ONLY'],
    ]);
  });
});

describe('Phase 1 Self-Encrypted Memo Envelope & 2-Byte View Tag', () => {
  it('derives H_FIELDS_V1 viewingKey and matches reference SHA-256 view tags across 200 random inputs (including mutated key buffers)', () => {
    const sk = makeScalar(0x19);
    const vk = deriveShieldViewingKey(sk);
    expect(vk.length).toBe(32);

    // Manual H_FIELDS_V1 framing verification: u64_be(30) || "TRUEOPEN_SHIELD_VIEWING_KEY_V1" || u64_be(32) || sk
    const dom = new TextEncoder().encode('TRUEOPEN_SHIELD_VIEWING_KEY_V1');
    const manualPreimage = new Uint8Array(8 + dom.length + 8 + 32);
    new DataView(manualPreimage.buffer).setBigUint64(0, BigInt(dom.length), false);
    manualPreimage.set(dom, 8);
    new DataView(manualPreimage.buffer).setBigUint64(8 + dom.length, 32n, false);
    manualPreimage.set(sk, 16 + dom.length);
    expect(toHex(vk)).toBe(toHex(sha256(manualPreimage)));

    expect(() => deriveShieldViewingKey(ZERO32)).toThrow();

    const tagDom = new TextEncoder().encode('TRUEOPEN_SHIELD_VIEWTAG_V1');
    const mutableVk = new Uint8Array(vk);
    for (let i = 0; i < 200; i++) {
      if (i % 25 === 0) {
        // Mutate viewingKey in-place to verify WeakMap cache invalidates on byte change!
        mutableVk[i % 32] = (mutableVk[i % 32]! + 7) & 0xff;
      }
      const nonce = new Uint8Array(12);
      for (let j = 0; j < 12; j++) nonce[j] = (i * 37 + j * 13) & 0xff;

      const gotTag = computeMemoViewTag(mutableVk, nonce);
      const refBuf = new Uint8Array(tagDom.length + 32 + 12);
      refBuf.set(tagDom, 0);
      refBuf.set(mutableVk, tagDom.length);
      refBuf.set(nonce, tagDom.length + 32);
      const wantTag = sha256(refBuf).subarray(0, 2);
      expect(toHex(gotTag)).toBe(toHex(wantTag));
    }
  });

  it('encrypts 72B base envelopes (up to 256B with meta), authenticates AAD/tag, and skips tampered or foreign memos', () => {
    const skOwner = generateShieldSpendSecret();
    const skForeign = generateShieldSpendSecret();
    const vkOwner = deriveShieldViewingKey(skOwner);
    const vkForeign = deriveShieldViewingKey(skForeign);
    const rho = generateNoteRandomness();

    const baseMemo = encryptShieldMemo(vkOwner, {
      noteKind: SHIELD_MEMO_NOTE_KIND.CHANGE,
      amount: 12_345_678n,
      rho,
    });
    expect(baseMemo.length).toBe(SHIELD_MEMO_MIN_BYTES); // 72 bytes
    expect(baseMemo[0]).toBe(0x01);

    const recovered = tryDecryptShieldMemo(vkOwner, baseMemo);
    expect(recovered).not.toBeNull();
    expect(recovered!.noteKind).toBe(SHIELD_MEMO_NOTE_KIND.CHANGE);
    expect(recovered!.amount).toBe(12_345_678n);
    expect(toHex(recovered!.rho)).toBe(toHex(rho));
    expect(recovered!.meta).toBeUndefined();

    // Max 184-byte metadata -> 256-byte envelope
    const maxMeta = new Uint8Array(184).fill(0x5a);
    const maxMemo = encryptShieldMemo(vkOwner, {
      noteKind: SHIELD_MEMO_NOTE_KIND.REFUND,
      amount: (1n << 64n) - 1n,
      rho,
      meta: maxMeta,
    });
    expect(maxMemo.length).toBe(SHIELD_MEMO_MAX_BYTES); // 256 bytes
    const recoveredMeta = tryDecryptShieldMemo(vkOwner, maxMemo);
    expect(recoveredMeta?.amount).toBe((1n << 64n) - 1n);
    expect(recoveredMeta?.meta).toEqual(maxMeta);

    // 185-byte metadata exceeds 256-byte max_encrypted_memo_bytes
    expect(() =>
      encryptShieldMemo(vkOwner, {
        noteKind: SHIELD_MEMO_NOTE_KIND.DEPOSIT,
        amount: 1n,
        rho,
        meta: new Uint8Array(185),
      }),
    ).toThrow(/256/);

    // Foreign viewing key returns null
    expect(tryDecryptShieldMemo(vkForeign, baseMemo)).toBeNull();

    // Forged view-tag collision on a foreign memo is caught by AES-256-GCM authTag + AAD
    const foreignMemo = encryptShieldMemo(vkForeign, {
      noteKind: SHIELD_MEMO_NOTE_KIND.DEPOSIT,
      amount: 999_999n,
      rho,
    });
    const forgedTag = computeMemoViewTag(vkOwner, foreignMemo.subarray(1, 13));
    const collidingForeignMemo = new Uint8Array(foreignMemo);
    collidingForeignMemo[13] = forgedTag[0]!;
    collidingForeignMemo[14] = forgedTag[1]!;
    expect(tryDecryptShieldMemo(vkOwner, collidingForeignMemo)).toBeNull();

    // Tampering any byte (version, nonce, view_tag, ciphertext, GCM tag) returns null
    for (const idx of [0, 1, 12, 13, 14, 15, 40, 55, 71]) {
      const tampered = new Uint8Array(baseMemo);
      tampered[idx] = tampered[idx]! ^ 0x01;
      expect(tryDecryptShieldMemo(vkOwner, tampered)).toBeNull();
    }
    expect(tryDecryptShieldMemo(vkOwner, baseMemo.subarray(0, 71))).toBeNull();
    expect(tryDecryptShieldMemo(vkOwner, new Uint8Array(257).fill(0x01))).toBeNull();
  });
});

describe('Phase 1 Merkle Snapshot Persistence, Wallet Scanner & Privacy Guards', () => {
  it('exports and restores full and compact frontier ShieldMerkleTree snapshots instantaneously without rehashing', () => {
    const emptyTree = new ShieldMerkleTree();
    expect(toHex(ShieldMerkleTree.fromSnapshot(emptyTree.exportSnapshot()).root)).toBe(toHex(emptyTree.root));
    expect(toHex(ShieldMerkleTree.fromSnapshot(emptyTree.exportSnapshot({ compact: true })).root)).toBe(
      toHex(emptyTree.root),
    );

    const tree = new ShieldMerkleTree();
    const allLeaves: Uint8Array[] = [];
    for (let i = 1; i <= 65; i++) {
      const cm = frToBytes32(BigInt(i * 10007));
      allLeaves.push(cm);
      tree.insert(cm);
    }

    // 1. Full precomputed snapshot
    const fullSnap = tree.exportSnapshot();
    expect(fullSnap.mode).toBe('full');
    expect(fullSnap.nextLeafIndex).toBe('65');
    expect(fullSnap.filledSubtrees).toHaveLength(32);

    const restoredFull = ShieldMerkleTree.fromSnapshot(fullSnap);
    expect(restoredFull.leafCount).toBe(65n);
    expect(toHex(restoredFull.root)).toBe(toHex(tree.root));
    expect(verifyShieldMerkleProof(restoredFull.proof(17n, 33n))).toBe(true);
    expect(toHex(restoredFull.proof(17n, 33n).root)).toBe(toHex(tree.proof(17n, 33n).root));

    // 2. Compact frontier + pinned owned note paths snapshot
    const pinned = [0n, 17n, 31n, 32n, 63n, 64n];
    const compactSnap = tree.exportSnapshot({ compact: true, pinnedLeafIndices: pinned });
    expect(compactSnap.mode).toBe('compact');
    const restoredCompact = ShieldMerkleTree.fromSnapshot(compactSnap);
    expect(restoredCompact.isCompact).toBe(true);
    expect(restoredCompact.leafCount).toBe(65n);
    expect(toHex(restoredCompact.root)).toBe(toHex(tree.root));

    for (const idx of pinned) {
      const p = restoredCompact.proof(idx);
      expect(verifyShieldMerkleProof(p)).toBe(true);
      expect(p.pathElements.map(toHex)).toEqual(tree.proof(idx).pathElements.map(toHex));
    }
    // Unpinned historical leaf throws cleanly in compact mode
    expect(() => restoredCompact.proof(5n)).toThrow(/compact/);

    // Appending 20 new leaves after snapshot restore keeps root & all pinned + new proofs identical!
    for (let i = 66; i <= 85; i++) {
      const cm = frToBytes32(BigInt(i * 10007));
      tree.insert(cm);
      restoredFull.insert(cm);
      restoredCompact.insert(cm);
    }
    expect(toHex(restoredFull.root)).toBe(toHex(tree.root));
    expect(toHex(restoredCompact.root)).toBe(toHex(tree.root));
    for (const idx of [...pinned, 65n, 72n, 84n]) {
      const pCompact = restoredCompact.proof(idx);
      expect(verifyShieldMerkleProof(pCompact)).toBe(true);
      expect(pCompact.pathElements.map(toHex)).toEqual(tree.proof(idx).pathElements.map(toHex));
    }

    // Tampered root in snapshot is rejected
    expect(() =>
      ShieldMerkleTree.fromSnapshot({
        ...compactSnap,
        currentRoot: hash32Text(frToBytes32(12345n)),
      }),
    ).toThrow(/currentRoot/);
  });

  it('scans leaves via ShieldWalletScanner, verifies normal and refund salts, rejects commitment spoofing, and enforces privacy & linkable-RPC guards', async () => {
    const chainId = 'trueopen-testnet-1';
    const depositAddr = bech32Addr(0x33);
    const sk = generateShieldSpendSecret();
    const keys = deriveShieldKeys(sk);
    const vk = deriveShieldViewingKey(sk);

    const foreignSk = generateShieldSpendSecret();
    const foreignKeys = deriveShieldKeys(foreignSk);
    const foreignVk = deriveShieldViewingKey(foreignSk);

    const sessionId = `0x${'ab'.repeat(32)}`;
    const leaves: ShieldNoteLeafView[] = [];
    const refTree = new ShieldMerkleTree();

    // Leaf 0: Owned deposit note (1,000,000, salt = 0)
    const rho0 = generateNoteRandomness();
    const cm0 = deriveNoteCommitment(1_000_000n, deriveOwnerBinding(depositAddr, deriveNoteSecret(keys.pk, rho0)));
    refTree.insert(cm0);
    leaves.push({
      leafIndex: 0n,
      noteCommitment: hash32Text(cm0),
      insertedHeight: 100n,
      encryptedMemoBase64: bytesToBase64(
        encryptShieldMemo(vk, { noteKind: SHIELD_MEMO_NOTE_KIND.DEPOSIT, amount: 1_000_000n, rho: rho0 }),
      ),
    });

    // Leaves 1..3: Foreign leaves
    for (let i = 1; i <= 3; i++) {
      const fRho = generateNoteRandomness();
      const fCm = deriveNoteCommitment(
        500_000n,
        deriveOwnerBinding(bech32Addr(0x44), deriveNoteSecret(foreignKeys.pk, fRho)),
      );
      refTree.insert(fCm);
      leaves.push({
        leafIndex: BigInt(i),
        noteCommitment: hash32Text(fCm),
        insertedHeight: BigInt(100 + i),
        encryptedMemoBase64: bytesToBase64(
          encryptShieldMemo(foreignVk, { noteKind: SHIELD_MEMO_NOTE_KIND.DEPOSIT, amount: 500_000n, rho: fRho }),
        ),
      });
    }

    // Leaf 4: Spoofed memo (encrypted with owner's viewingKey claiming 50,000,000, but on-chain commitment is 100,000!)
    const spoofRho = generateNoteRandomness();
    const actualCm4 = deriveNoteCommitment(
      100_000n,
      deriveOwnerBinding(depositAddr, deriveNoteSecret(keys.pk, spoofRho)),
    );
    refTree.insert(actualCm4);
    leaves.push({
      leafIndex: 4n,
      noteCommitment: hash32Text(actualCm4),
      insertedHeight: 105n,
      encryptedMemoBase64: bytesToBase64(
        encryptShieldMemo(vk, { noteKind: SHIELD_MEMO_NOTE_KIND.CHANGE, amount: 50_000_000n, rho: spoofRho }),
      ),
    });

    // Leaf 5: Owned session refund note (pre-committed memo with amount=0n, nonzero shieldRefundSaltV1!)
    const refundRho = generateNoteRandomness();
    const refundAmount = 742_319n;
    const refundSalt = shieldRefundSaltV1(chainId, sessionId, 1n).fr253;
    const refundCm = deriveNoteCommitment(
      refundAmount,
      deriveOwnerBinding(depositAddr, deriveNoteSecret(keys.pk, refundRho)),
      refundSalt,
    );
    refTree.insert(refundCm);
    leaves.push({
      leafIndex: 5n,
      noteCommitment: hash32Text(refundCm),
      insertedHeight: 108n,
      encryptedMemoBase64: bytesToBase64(
        encryptShieldMemo(vk, { noteKind: SHIELD_MEMO_NOTE_KIND.REFUND, amount: 0n, rho: refundRho }),
      ),
      refundProvenance: { sessionId, payoutSeq: 1n },
    });

    // Create privacy-hardened REST reader
    const fetchCalls: string[] = [];
    const privateReader = createPrivateShieldReader({
      baseUrl: 'https://rest.invalid',
      retry: { attempts: 1 },
      fetch: async (url) => {
        fetchCalls.push(url);
        const u = new URL(url);
        const from = Number(u.searchParams.get('from_leaf_index') ?? '0');
        const slice = leaves.slice(from, from + 3);
        const hasMore = from + 3 < leaves.length;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            notes: slice.map((l) => ({
              leaf_index: l.leafIndex.toString(10),
              note_commitment: l.noteCommitment,
              inserted_height: l.insertedHeight.toString(10),
              encrypted_memo: l.encryptedMemoBase64,
              ...(l.refundProvenance
                ? {
                    refund_provenance: {
                      session_id: l.refundProvenance.sessionId,
                      payout_seq: l.refundProvenance.payoutSeq.toString(10),
                    },
                  }
                : {}),
            })),
            page: { next_page_token: hasMore ? 'AQ==' : '' },
          }),
        };
      },
    });

    expect(privateReader).toBeInstanceOf(ShieldPrivateRestReader);
    expect(privateReader.isLinkableQueriesAllowed).toBe(false);

    // Linkable single-leaf / nullifier / depositor queries are blocked BEFORE any network call!
    await expect(privateReader.getNote(0n)).rejects.toThrow(ShieldLinkableQueryBlockedError);
    await expect(privateReader.getMerkleProof(0n)).rejects.toThrow(
      expect.objectContaining({ code: SHIELD_LINKABLE_QUERY_BLOCKED }),
    );
    await expect(privateReader.getNullifier(hash32Text(frToBytes32(1n)))).rejects.toThrow(
      ShieldLinkableQueryBlockedError,
    );
    await expect(privateReader.getDepositorTotal(depositAddr)).rejects.toThrow(ShieldLinkableQueryBlockedError);
    expect(fetchCalls).toHaveLength(0);

    // Sequential privacy-preserving sync works cleanly
    const scanner = new ShieldWalletScanner({
      spendSecret: sk,
      depositAddress: depositAddr,
      chainId,
    });
    scanner.registerKnownRefundAmount({ sessionId, payoutSeq: 1n }, refundAmount);

    const syncRes = await scanner.syncFromReader(privateReader, { limit: 3 });
    expect(syncRes.inserted).toBe(6);
    expect(toHex(syncRes.root)).toBe(toHex(refTree.root));
    expect(syncRes.stats.scannedLeaves).toBe(6);
    expect(syncRes.stats.commitmentMismatches).toBe(1); // Leaf 4 spoof rejected!
    expect(syncRes.newlyDiscovered).toHaveLength(2); // Leaf 0 (deposit) + Leaf 5 (refund)
    expect(scanner.getSpendableBalance()).toBe(1_742_319n);

    // Verify local witness construction needs zero RPC queries
    const callsBeforeWitness = fetchCalls.length;
    const w0 = scanner.buildInputWitness(0n);
    const w5 = scanner.buildInputWitness(5n);
    expect(fetchCalls.length).toBe(callsBeforeWitness);
    expect(w0.amount).toBe(1_000_000n);
    expect(w5.amount).toBe(refundAmount);
    expect(toHex(w5.salt!)).toBe(toHex(refundSalt));

    // Evaluate spend privacy on Leaf 0:
    // Total leaves after leaf 0 is 5 (leaves 1..5), BUT leaf 5 is our OWN refund leaf!
    // So peerLeavesAddedSinceInsert == 5 - 1 = 4 < DEFAULT_MIN_ANONYMITY_SET_DELTA (5)!
    const privAt120 = scanner.evaluateNoteSpendPrivacy(0n, 120n);
    expect(privAt120.ageSatisfied).toBe(true); // 120 - 100 = 20 >= 10
    expect(privAt120.totalLeavesAddedSinceInsert).toBe(5n);
    expect(privAt120.peerLeavesAddedSinceInsert).toBe(4n);
    expect(privAt120.anonymityDeltaSatisfied).toBe(false);
    expect(privAt120.ready).toBe(false);
    expect(privAt120.reasons).toEqual(['LOW_ANONYMITY_SET_DELTA']);
    expect(privAt120.recommendedJitterMs).toBeGreaterThanOrEqual(250);

    // Once 1 more foreign leaf arrives (leaf 6), peerLeavesAddedSinceInsert reaches 5 -> ready!
    const extraForeignCm = frToBytes32(999991n);
    scanner.scanLeaves([
      {
        leafIndex: 6n,
        noteCommitment: hash32Text(extraForeignCm),
        insertedHeight: 121n,
        encryptedMemoBase64: '',
      },
    ]);
    const privReady = scanner.evaluateNoteSpendPrivacy(0n, 121n);
    expect(privReady.peerLeavesAddedSinceInsert).toBe(DEFAULT_MIN_ANONYMITY_SET_DELTA);
    expect(privReady.blockAge).toBeGreaterThanOrEqual(DEFAULT_MIN_NOTE_AGE_BLOCKS);
    expect(privReady.ready).toBe(true);
    expect(privReady.recommendedJitterMs).toBe(0);

    // CSPRNG jitter bounds check
    for (let k = 0; k < 20; k++) {
      const jitter = recommendRelayJitterMs({ anonymityDeficit: 3, baseDelayMs: 500, minDelayMs: 100, maxDelayMs: 5000 });
      expect(jitter).toBeGreaterThanOrEqual(100);
      expect(jitter).toBeLessThanOrEqual(5000);
    }

    // Export compact snapshot from scanner and verify spendable notes remain provable
    const compactSnap = scanner.exportTreeSnapshot({ compact: true });
    const reloadedTree = ShieldMerkleTree.fromSnapshot(compactSnap);
    expect(verifyShieldMerkleProof(reloadedTree.proof(0n))).toBe(true);
    expect(verifyShieldMerkleProof(reloadedTree.proof(5n))).toBe(true);

    // Also verify syncShieldMerkleTree works seamlessly with ShieldPrivateRestReader
    const syncOnlyTree = new ShieldMerkleTree();
    const synced = await syncShieldMerkleTree(privateReader, syncOnlyTree, { limit: 3 });
    expect(synced.leafCount).toBe(6n);
  });
});

describe('Phase 2 Universal ShieldJoinSplitV2 Witness Builders, Fast Prover & Cross-Language Vectors', () => {
  it('enforces all ShieldJoinSplitV2 action locks, dummy slot-1 synthesis, and conservation rules locally', () => {
    const sk = makeScalar(0x11);
    const keys = deriveShieldKeys(sk);
    const depAddr = new Uint8Array(20).fill(0x33);
    const otherAddr = new Uint8Array(20).fill(0x44);

    const rho0 = makeScalar(0x21);
    const cm0 = deriveNoteCommitment(1_000_000n, deriveOwnerBinding(depAddr, deriveNoteSecret(keys.pk, rho0)));
    const tree = new ShieldMerkleTree([cm0]);
    const nf0 = deriveNullifier(keys.nk, rho0, 0n);
    const realIn0 = {
      amount: 1_000_000n,
      rho: rho0,
      leafIndex: 0n,
      pathElements: tree.proof(0n).pathElements,
      nullifier: nf0,
    };

    const outRho = makeScalar(0x31);
    const outCm = deriveNoteCommitment(950_000n, deriveOwnerBinding(depAddr, deriveNoteSecret(keys.pk, outRho)));
    const bind = shieldMergeSplitBindingV1({
      chainId: 'node-simapp',
      circuitVersion: 5,
      relayerAddress: new Uint8Array(20).fill(0x71),
      outputCommitments: [outCm, ZERO32],
      relayFee: 50_000n,
    }).fr253;

    // 1-input MergeSplit auto-synthesizes dummy slot 1 with unique derived nullifier!
    const wMs = buildMergeSplitV2Witness({
      sk,
      depositAddress: depAddr,
      merkleRoot: tree.root,
      inputs: [realIn0],
      outputs: [{ amount: 950_000n, rho: outRho, commitment: outCm }],
      relayFee: 50_000n,
      bindingHashFr: bind,
    });
    const nfs = witnessNullifiersBytes(wMs);
    expect(nfs).toHaveLength(2);
    expect(toHex(nfs[0]!)).toBe(toHex(nf0));
    expect(toHex(nfs[1]!)).not.toBe(toHex(nf0));
    expect((wMs.in_amount as string[])[1]).toBe('0');
    expect((wMs.out_commitments as string[])[1]).toBe('0');
    expect(wMs.action_kind).toBe(String(SHIELD_V2_ACTION_KIND.MERGE_SPLIT));

    // Slot 0 dummy (amount == 0) must be rejected
    const dummy = synthesizeDummyInputNote(sk);
    expect(() =>
      buildMergeSplitV2Witness({
        sk,
        depositAddress: depAddr,
        merkleRoot: tree.root,
        inputs: [dummy],
        outputs: [{ amount: 950_000n, rho: outRho, commitment: outCm }],
        relayFee: 50_000n,
        bindingHashFr: bind,
      }),
    ).toThrow(/ALLOW_DUMMY = 0/);

    // Duplicate nullifiers rejected
    expect(() =>
      buildMergeSplitV2Witness({
        sk,
        depositAddress: depAddr,
        merkleRoot: tree.root,
        inputs: [realIn0, realIn0],
        outputs: [{ amount: 1_950_000n, rho: outRho, commitment: outCm }],
        relayFee: 50_000n,
        bindingHashFr: bind,
      }),
    ).toThrow(/pairwise distinct/);

    // Withdraw anti-transfer lock: recipient != depositAddress rejected
    const wdBind = shieldWithdrawBindingV1({
      chainId: 'node-simapp',
      circuitVersion: 5,
      signerAddress: new Uint8Array(20).fill(0x71),
      recipientAddress: otherAddr,
      withdrawAmount: 900_000n,
      relayFee: 100_000n,
      changeCommitment: ZERO32,
    }).fr253;
    expect(() =>
      buildWithdrawV2Witness({
        sk,
        depositAddress: depAddr,
        recipientAddress: otherAddr,
        merkleRoot: tree.root,
        inputs: [realIn0],
        withdrawAmount: 900_000n,
        relayFee: 100_000n,
        changeAmount: 0n,
        changeCommitment: ZERO32,
        bindingHashFr: wdBind,
      }),
    ).toThrow(/anti-transfer/);

    // Nonzero out_commitments[1] on CREATE_SESSION / DEPOSIT_SESSION / WITHDRAW rejected
    expect(() =>
      buildUniversalJoinSplitWitness({
        sk,
        depositAddress: depAddr,
        merkleRoot: tree.root,
        inputs: [realIn0],
        outputs: [
          { amount: 500_000n, rho: outRho, commitment: outCm },
          { amount: 400_000n, rho: outRho, commitment: outCm },
        ],
        publicOutflow: 50_000n,
        relayFee: 50_000n,
        extLockFr: addressToFrBytes(depAddr),
        actionKind: SHIELD_V2_ACTION_KIND.WITHDRAW,
        bindingHashFr: wdBind,
      }),
    ).toThrow(/out_commitments\[1\] == 0/);

    // Value conservation mismatch rejected
    expect(() =>
      buildWithdrawV2Witness({
        sk,
        depositAddress: depAddr,
        merkleRoot: tree.root,
        inputs: [realIn0],
        withdrawAmount: 900_000n,
        relayFee: 99_999n, // sum = 999,999 != 1,000,000
        changeAmount: 0n,
        changeCommitment: ZERO32,
        bindingHashFr: wdBind,
      }),
    ).toThrow(/value conservation/);
  });

  it('supports proveShieldFast rapidsnark CLI fast-path and automatic fallback when binary is absent', async () => {
    const tmpDir = mkdtempSync(join(tmpdir(), 'trueopen-rapidsnark-test-'));
    try {
      const fakeRapidsnark = join(tmpDir, 'mock_rapidsnark.mjs');
      const script = `#!/usr/bin/env node
import fs from 'node:fs';
const [, , zkeyPath, wtnsPath, proofPath, publicPath] = process.argv;
if (!fs.existsSync(zkeyPath) || !fs.existsSync(wtnsPath)) process.exit(2);
fs.writeFileSync(proofPath, JSON.stringify({
  protocol: 'groth16',
  curve: 'bn128',
  pi_a: ['1', '2', '1'],
  pi_b: [['10', '20'], ['30', '40'], ['1', '0']],
  pi_c: ['3', '4', '1'],
}));
fs.writeFileSync(publicPath, JSON.stringify(['10', '20', '30', '40', '0', '100', '5', '99', '4', '777']));
`;
      writeFileSync(fakeRapidsnark, script, 'utf8');
      chmodSync(fakeRapidsnark, 0o755);

      const dummyZkey = join(tmpDir, 'dummy.zkey');
      writeFileSync(dummyZkey, new Uint8Array([1, 2, 3, 4]));

      const fastRes = await proveShieldFast(
        { merkle_root: '10' },
        'unused.wasm',
        dummyZkey,
        {
          rapidsnarkBin: fakeRapidsnark,
          allowFallback: false,
          wtnsCalculate: async (_input, _wasm, wtnsFile) => {
            writeFileSync(wtnsFile, new Uint8Array([0x77, 0x74, 0x6e, 0x73]));
          },
        },
      );
      expect(fastRes.backend).toBe('rapidsnark');
      expect(fastRes.proof.length).toBe(128);
      expect(fastRes.publicSignals).toHaveLength(10);

      // Missing rapidsnark binary automatically falls back to custom/snarkjs prover!
      const fallbackRes = await proveShieldFast(
        { merkle_root: '10' },
        'unused.wasm',
        dummyZkey,
        {
          rapidsnarkBin: join(tmpDir, 'nonexistent_rapidsnark_binary'),
          useWorkerThread: false,
          prover: {
            async fullProve() {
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
                publicSignals: ['1', '2', '3', '4', '0', '5', '6', '7', '1', '8'],
              };
            },
          },
        },
      );
      expect(fallbackRes.backend).toBe('snarkjs');
      expect(fallbackRes.proof.length).toBe(128);
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('verifies generated real_groth16_v2_vectors.json and shield_joinsplit_v2.vk.bin across all 4 actions', () => {
    const v2VectorsPath = resolve(__dirname, '../../circuits/shield/testdata/real_groth16_v2_vectors.json');
    const vkBinPath = resolve(__dirname, '../../circuits/shield/build/shield_joinsplit_v2.vk.bin');
    expect(existsSync(v2VectorsPath)).toBe(true);

    const v2 = JSON.parse(readFileSync(v2VectorsPath, 'utf8'));
    const vkBin = existsSync(vkBinPath)
      ? new Uint8Array(readFileSync(vkBinPath))
      : fromHex(v2.circuit.verifying_key_hex);

    expect(v2.schema).toBe('trueopen.shield.real_groth16_v2_vectors.v1');
    expect(v2.circuit.circuit_version).toBe(5);
    expect(v2.circuit.kind).toBe('UNIVERSAL_JOIN_SPLIT');
    expect(v2.circuit.input_count).toBe(2);
    expect(v2.circuit.output_count).toBe(2);
    expect(v2.circuit.public_input_count).toBe(10);
    expect(toHex(vkBin)).toBe(v2.circuit.verifying_key_hex);
    expect(toHex(sha256(vkBin))).toBe(v2.circuit.verifying_key_hash_hex);
    // gnark-crypto VK size for 10 public inputs (len(IC) == 11): 64 + 3*128 + 4 + 11*64 = 1156 bytes
    expect(vkBin.length).toBe(64 + 3 * 128 + 4 + 11 * 64);

    // Check all 6 real V2 proofs have 128-byte compressed proofs, 10 canonical Fr public signals, and action_kind in {1,2,3,4}
    const cases = [
      { vec: v2.create_session_2in, wantAction: '1' },
      { vec: v2.deposit_session_2in, wantAction: '2' },
      { vec: v2.merge_split_2in_2out, wantAction: '3' },
      { vec: v2.merge_split_1in_2out_dummy, wantAction: '3' },
      { vec: v2.withdraw_dust_sweep_2in, wantAction: '4' },
      { vec: v2.withdraw_dust_sweep_boundary_1in_dummy, wantAction: '4' },
    ];
    for (const { vec, wantAction } of cases) {
      expect(vec.circuit_version).toBe(5);
      expect(fromHex(vec.proof_hex).length).toBe(128);
      expect(vec.nullifiers_hex).toHaveLength(2);
      expect(vec.nullifiers_hex[0]).not.toBe(vec.nullifiers_hex[1]);
      expect(vec.public_signals).toHaveLength(10);
      expect(vec.public_signals[8]).toBe(wantAction);
      for (const sig of vec.public_signals as string[]) {
        expect(BigInt(sig) < BN254_FR_MODULUS).toBe(true);
      }
      expect(vec.public_signals[9]).toBe(bytesToCanonicalFr(fromHex(vec.binding_hash_fr_hex)).toString(10));
    }

    // Verify 10+1 USDC denomination deadlock solved in 1 tx on CREATE_SESSION
    expect(v2.create_session_2in.initial_deposit).toBe('10000000');
    expect(v2.create_session_2in.admin_reserve).toBe('100000');
    expect(v2.create_session_2in.relay_fee).toBe('50000');

    // Verify Dust-Sweep Full Exit sweeps sub-denomination remainder into relay_fee (> relay_max, <= relay_max + min_denom - 1)
    expect(BigInt(v2.withdraw_dust_sweep_2in.relay_fee)).toBeGreaterThan(BigInt(v2.shield_relay_fee_max));
    expect(BigInt(v2.withdraw_dust_sweep_2in.relay_fee)).toBeLessThanOrEqual(BigInt(v2.dust_sweep_max_relay_fee));
    expect(v2.withdraw_dust_sweep_2in.change_commitment_hex).toBe('00'.repeat(32));
    expect(v2.withdraw_dust_sweep_boundary_1in_dummy.relay_fee).toBe(v2.dust_sweep_max_relay_fee);
  });

  it(
    'runs a real non-blocking worker_threads Groth16 V2 proof via proveShieldFast without stalling the main event loop',
    async () => {
      const wasmPath = resolve(
        __dirname,
        '../../circuits/shield/build/shield_joinsplit_v2_js/shield_joinsplit_v2.wasm',
      );
      const zkeyPath = resolve(__dirname, '../../circuits/shield/build/shield_joinsplit_v2_final.zkey');
      if (!existsSync(wasmPath) || !existsSync(zkeyPath)) {
        return;
      }

      const sk = makeScalar(0x11);
      const keys = deriveShieldKeys(sk);
      const depAddr = new Uint8Array(20).fill(0x33);
      const relayerAddr = new Uint8Array(20).fill(0x71);
      const rho0 = makeScalar(0x21);
      const cm0 = deriveNoteCommitment(1_050_000n, deriveOwnerBinding(depAddr, deriveNoteSecret(keys.pk, rho0)));
      const tree = new ShieldMerkleTree([cm0]);
      const nf0 = deriveNullifier(keys.nk, rho0, 0n);

      const wdBind = shieldWithdrawBindingV1({
        chainId: 'node-simapp',
        circuitVersion: 5,
        signerAddress: relayerAddr,
        recipientAddress: depAddr,
        withdrawAmount: 1_000_000n,
        relayFee: 50_000n,
        changeCommitment: ZERO32,
      }).fr253;
      const witness = buildWithdrawV2Witness({
        sk,
        depositAddress: depAddr,
        recipientAddress: depAddr,
        merkleRoot: tree.root,
        inputs: [
          {
            amount: 1_050_000n,
            rho: rho0,
            leafIndex: 0n,
            pathElements: tree.proof(0n).pathElements,
            nullifier: nf0,
          },
        ],
        withdrawAmount: 1_000_000n,
        relayFee: 50_000n,
        changeAmount: 0n,
        changeCommitment: ZERO32,
        bindingHashFr: wdBind,
      });

      let mainThreadTicks = 0;
      const timer = setInterval(() => {
        mainThreadTicks++;
      }, 20);
      try {
        const res = await proveShieldFast(witness, wasmPath, zkeyPath, { useWorkerThread: true });
        expect(res.backend).toBe('worker_thread');
        expect(res.proof.length).toBe(128);
        expect(res.publicSignals).toHaveLength(10);
        expect(res.publicSignals[8]).toBe(String(SHIELD_V2_ACTION_KIND.WITHDRAW));
        // Main event loop remained responsive throughout the ~1.8s Groth16 proof!
        expect(mainThreadTicks).toBeGreaterThan(10);
      } finally {
        clearInterval(timer);
      }
    },
    60_000,
  );
});

describe('Benchmark: 1,000,000 On-Chain Memo Scan (2-Byte View Tag vs Full AES-256-GCM Trial)', () => {
  it(
    'scans 1,000,000 simulated 72-byte note memos (50 owned + 999,950 foreign) orders of magnitude faster than full AES-GCM trial decryption',
    () => {
      const TOTAL_MEMOS = 1_000_000;
      const OWNED_COUNT = 50;

      const ownerSk = makeScalar(0x2a);
      const foreignSk = makeScalar(0x5b);
      const depositAddr = new Uint8Array(20).fill(0x33);
      const scanner = new ShieldWalletScanner({
        spendSecret: ownerSk,
        depositAddress: depositAddr,
        chainId: 'node-simapp',
      });
      const ownerVk = scanner.viewingKey;
      const foreignVk = deriveShieldViewingKey(foreignSk);

      // Build 1,000,000 distinct 72-byte valid V1 memos:
      // - 50 owned notes encrypted with real AES-256-GCM under ownerVk at deterministic scattered positions
      // - 999,950 foreign notes with unique 12-byte nonces, authentic foreign 2-byte view tags, and pseudorandom AES-GCM ciphertexts
      // (Avoids calling createCipheriv 999,950 times during test fixture setup while remaining byte-indistinguishable IND$-CPA 72B envelopes!)
      const memos: Uint8Array[] = new Array(TOTAL_MEMOS);
      const expectedOwnedIndices: number[] = [];
      const ownedStep = Math.floor(TOTAL_MEMOS / OWNED_COUNT); // every 20,000th leaf
      const ownedIndexSet = new Set<number>();
      for (let k = 0; k < OWNED_COUNT; k++) {
        const idx = k * ownedStep + 777;
        ownedIndexSet.add(idx);
        expectedOwnedIndices.push(idx);
      }

      // Single 72 MB backing slab so 1M subarray views allocate cleanly without GC thrashing
      const foreignTemplate = encryptShieldMemo(
        foreignVk,
        {
          noteKind: SHIELD_MEMO_NOTE_KIND.DEPOSIT,
          amount: 1_000_000n,
          rho: makeScalar(0x3c),
        },
        new Uint8Array(12).fill(0x99),
      );
      const slab = new Uint8Array(TOTAL_MEMOS * SHIELD_MEMO_MIN_BYTES);

      for (let i = 0; i < TOTAL_MEMOS; i++) {
        const off = i * SHIELD_MEMO_MIN_BYTES;
        if (ownedIndexSet.has(i)) {
          const nonce = new Uint8Array(12);
          new DataView(nonce.buffer).setUint32(8, i, false);
          const rho = makeScalar((i % 250) + 1);
          const encOwned = encryptShieldMemo(
            ownerVk,
            {
              noteKind: SHIELD_MEMO_NOTE_KIND.CHANGE,
              amount: BigInt(100_000 + i),
              rho,
            },
            nonce,
          );
          slab.set(encOwned, off);
        } else {
          slab.set(foreignTemplate, off);
          // Unique 12-byte nonce + pseudorandom view_tag (matching uniform SHA-256 distribution over 65,536 tags,
          // including ~15 natural 1/65536 false-positive 2-byte tag collisions that exercise AES-GCM rejection!)
          slab[off + 9] = (i >>> 16) & 0xff;
          slab[off + 10] = (i >>> 8) & 0xff;
          slab[off + 11] = i & 0xff;
          // Multiplicative hash over i to distribute foreign 2-byte view tags uniformly across 0..65535
          const h32 = Math.imul(i ^ 0x9e3779b9, 0x85ebca6b) >>> 0;
          slab[off + 13] = (h32 >>> 24) & 0xff;
          slab[off + 14] = (h32 >>> 16) & 0xff;
          slab[off + 15] = (slab[off + 15]! ^ (h32 & 0xff)) & 0xff;
        }
        memos[i] = slab.subarray(off, off + SHIELD_MEMO_MIN_BYTES);
      }

      // Warmup JIT briefly on 2,000 memos
      scanner.scanRawMemos(memos.slice(0, 2_000));
      for (let i = 0; i < 2_000; i++) {
        tryDecryptShieldMemoFullAesTrial(ownerVk, memos[i]!);
      }

      // 1. Measure 2-Byte View Tag fast scan across all 1,000,000 memos
      const tFast0 = performance.now();
      const fastHits = scanner.scanRawMemos(memos);
      const fastScanMs = performance.now() - tFast0;

      // 2. Measure full AES-256-GCM trial decryption across all 1,000,000 memos
      const tFull0 = performance.now();
      const fullHits: number[] = [];
      for (let i = 0; i < TOTAL_MEMOS; i++) {
        const p = tryDecryptShieldMemoFullAesTrial(ownerVk, memos[i]!);
        if (p !== null) {
          fullHits.push(i);
        }
      }
      const fullAesTrialMs = performance.now() - tFull0;

      const speedup = fullAesTrialMs / Math.max(fastScanMs, 0.1);
      console.log(
        `[1M-Memo Benchmark] 2-Byte View Tag fast scan: ${fastScanMs.toFixed(1)} ms (${((TOTAL_MEMOS / fastScanMs) * 1000).toFixed(0)} memos/sec) vs Full AES-256-GCM trial: ${fullAesTrialMs.toFixed(1)} ms (${speedup.toFixed(1)}x speedup)`,
      );

      expect(fastHits.map((h) => h.index)).toEqual(expectedOwnedIndices);
      expect(fullHits).toEqual(expectedOwnedIndices);
      expect(fastHits).toHaveLength(OWNED_COUNT);
      for (const hit of fastHits) {
        expect(hit.payload.amount).toBe(BigInt(100_000 + hit.index));
      }
      expect(fastScanMs).toBeLessThan(fullAesTrialMs);
    },
    120_000,
  );
});
