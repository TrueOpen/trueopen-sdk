import { readFileSync } from 'node:fs';
import { fromBinary } from '@bufbuild/protobuf';
import { bech32 } from '@scure/base';
import { describe, expect, it } from 'vitest';
import { MsgDepositShieldSchema, MsgWithdrawShieldSchema } from '../../src/gen/shield/v1/msg_pb';
import {
  BN254_FR_MODULUS,
  SHIELD_MAX_LEAVES,
  ShieldMerkleTree,
  deriveNullifier,
  encodeMsgDepositShield,
  encodeMsgWithdrawShield,
  aminoMsgWithdrawShield,
  frToBytes32,
  poseidonHashBigInts,
  shieldCreateSessionBindingV1,
  shieldDepositSessionBindingV1,
  shieldMergeSplitBindingV1,
  shieldRefundSaltV1,
  shieldWithdrawBindingV1,
  verifyShieldMerkleProof,
} from '../../src/shield/index';
import type { ShieldMerkleProof } from '../../src/shield/index';
import { fromHex, toHex } from '../../src/util/bytes';

/**
 * Anchor: test/fixtures/vectors/shield_poseidon_v1.json, computed with
 * github.com/iden3/go-iden3-crypto/poseidon (independent of the SDK's Poseidon).
 */
interface PoseidonFixture {
  circomlib: { in: string[]; out_decimal: string; out_hex: string }[];
  random: { in: string[]; out_decimal: string }[];
  merkle: { leaves: string[]; roots: string[]; path_4_at_9: string[]; path_2_at_5: string[]; path_8_at_9: string[] };
}
const V = JSON.parse(readFileSync('test/fixtures/vectors/shield_poseidon_v1.json', 'utf8')) as PoseidonFixture;

const fr = (dec: string): Uint8Array => frToBytes32(BigInt(dec));
const code = (c: string) => expect.objectContaining({ code: c });
const addr = (byte: number): string => bech32.encode('trueopen', bech32.toWords(new Uint8Array(20).fill(byte)));
const CM = fr(V.merkle.leaves[0]!);
const CM2 = fr(V.merkle.leaves[1]!);
const ZERO = new Uint8Array(32);

describe('Circomlib Poseidon (go-iden3-crypto vectors)', () => {
  it('matches the circomlib vectors for 1, 2, 3 and 4 inputs', () => {
    expect(V.circomlib.map((c) => c.in.length)).toEqual([1, 2, 3, 4]);
    for (const c of V.circomlib) {
      const out = poseidonHashBigInts(c.in.map(BigInt));
      expect(out.toString(10), c.in.join(',')).toBe(c.out_decimal);
      expect(toHex(frToBytes32(out))).toBe(c.out_hex);
    }
  });

  it('matches 100 random and edge-value vectors (0, r-1, r-2) for 1..4 inputs', () => {
    expect(V.random).toHaveLength(100);
    for (const c of V.random) {
      expect(poseidonHashBigInts(c.in.map(BigInt)).toString(10), c.in.join(',')).toBe(c.out_decimal);
    }
  });
});

describe('ShieldMerkleTree', () => {
  const leaves = V.merkle.leaves.map(fr);

  it('matches the reference roots after each of 9 inserts and the reference paths, current and historical', () => {
    const tree = new ShieldMerkleTree();
    leaves.forEach((leaf, i) => {
      const ins = tree.insert(leaf);
      expect(ins.leafIndex).toBe(BigInt(i));
      expect(BigInt(`0x${toHex(ins.root)}`).toString(10), `root after ${i + 1}`).toBe(V.merkle.roots[i]);
    });
    const cases: [bigint, bigint | undefined, string[], number][] = [
      [4n, undefined, V.merkle.path_4_at_9, 9],
      [8n, 9n, V.merkle.path_8_at_9, 9],
      [2n, 5n, V.merkle.path_2_at_5, 5],
    ];
    for (const [leaf, at, path, count] of cases) {
      const proof = tree.proof(leaf, at);
      expect(proof.pathElements.map((p) => BigInt(`0x${toHex(p)}`).toString(10)), `leaf ${leaf} at ${count}`).toEqual(path);
      expect(BigInt(`0x${toHex(proof.root)}`).toString(10)).toBe(V.merkle.roots[count - 1]);
      expect(proof.leafCount).toBe(BigInt(count));
      expect(verifyShieldMerkleProof(proof)).toBe(true);
    }
  });

  it('proves every leaf against the root of each prefix, across a level boundary (33 leaves)', () => {
    const tree = new ShieldMerkleTree();
    const roots: string[] = [];
    for (let i = 0; i < 33; i++) {
      // Distinct canonical leaves derived from the reference ones.
      tree.insert(frToBytes32((BigInt(V.merkle.leaves[i % 9]!) + BigInt(i)) % BN254_FR_MODULUS || 1n));
      roots.push(toHex(tree.root));
    }
    for (const count of [1, 2, 3, 5, 8, 16, 17, 31, 32, 33]) {
      for (let leaf = 0; leaf < count; leaf++) {
        const proof = tree.proof(BigInt(leaf), BigInt(count));
        expect(toHex(proof.root), `leaf ${leaf} at ${count}`).toBe(roots[count - 1]);
        expect(verifyShieldMerkleProof(proof), `leaf ${leaf} at ${count}`).toBe(true);
      }
    }
  });

  it('bounds leaf indexes, prefix counts and capacity', () => {
    const tree = new ShieldMerkleTree(leaves.slice(0, 3));
    expect(() => tree.proof(3n)).toThrow(code('SDK_LOCAL_SHIELD_INVALID'));
    expect(() => tree.proof(-1n)).toThrow(code('SDK_LOCAL_SHIELD_INVALID'));
    expect(() => tree.proof(0n, 4n)).toThrow(code('SDK_LOCAL_SHIELD_INVALID'));
    expect(() => tree.proof(1n, 1n)).toThrow(code('SDK_LOCAL_SHIELD_INVALID'));
    expect(() => tree.insert(ZERO)).toThrow(code('SDK_LOCAL_SHIELD_INVALID'));
    expect(() => tree.insert(frToBytes32(BN254_FR_MODULUS - 1n).map((b, i) => (i === 31 ? b + 1 : b)))).toThrow(code('SDK_LOCAL_SHIELD_INVALID_FR'));
    // A JS array cannot actually hold 2^32 leaves; stand in for a full tree.
    const full = new ShieldMerkleTree();
    (full as unknown as { levels: unknown[] }).levels[0] = { length: 2 ** 32, push: () => 0 };
    expect(() => full.insert(CM)).toThrow(/full/);
  });

  it('verifyShieldMerkleProof returns false (never throws) on aliased, out-of-range or non-canonical proofs', () => {
    const tree = new ShieldMerkleTree(leaves);
    const good = tree.proof(4n);
    expect(verifyShieldMerkleProof(good)).toBe(true);
    const bad = (p: Partial<ShieldMerkleProof>): boolean => verifyShieldMerkleProof({ ...good, ...p });
    // leafIndex + 2^32 has the same low 32 bits: the old check accepted it.
    expect(bad({ leafIndex: 4n + SHIELD_MAX_LEAVES, leafCount: SHIELD_MAX_LEAVES + 9n })).toBe(false);
    expect(bad({ leafIndex: -1n })).toBe(false);
    expect(bad({ leafCount: 4n })).toBe(false);
    expect(bad({ pathElements: good.pathElements.slice(1) })).toBe(false);
    const nonCanonical = [...good.pathElements];
    nonCanonical[3] = fromHex(BN254_FR_MODULUS.toString(16).padStart(64, '0'));
    expect(bad({ pathElements: nonCanonical })).toBe(false);
    expect(bad({ root: new Uint8Array(32).fill(0xff) })).toBe(false);
    expect(bad({ commitment: new Uint8Array(31) })).toBe(false);
  });

  it('deriveNullifier takes leaf_index in [0, 2^32)', () => {
    const nk = fr(V.merkle.leaves[2]!);
    const rho = fr(V.merkle.leaves[3]!);
    expect(() => deriveNullifier(nk, rho, SHIELD_MAX_LEAVES - 1n)).not.toThrow();
    expect(() => deriveNullifier(nk, rho, SHIELD_MAX_LEAVES)).toThrow(code('SDK_LOCAL_SHIELD_INVALID'));
    expect(() => deriveNullifier(nk, rho, 1n << 40n)).toThrow(code('SDK_LOCAL_SHIELD_INVALID'));
    expect(() => deriveNullifier(nk, rho, -1n)).toThrow(code('SDK_LOCAL_SHIELD_INVALID'));
  });
});

describe('binding validators', () => {
  const merge = { chainId: 'trueopen-testnet-1', circuitVersion: 3, relayerAddress: addr(0x11), outputCommitments: [CM, ZERO], relayFee: '1000' };
  const withdraw = {
    chainId: 'trueopen-testnet-1', circuitVersion: 4, signerAddress: addr(0x11), recipientAddress: addr(0x33),
    withdrawAmount: '10000000', relayFee: '1000', changeCommitment: ZERO,
  };
  const deposit = {
    chainId: 'trueopen-testnet-1', circuitVersion: 2, relayerAddress: addr(0x11), sessionId: `0x${'aa'.repeat(32)}`,
    refundOwnerBinding: CM, depositAmount: '1000000', relayFee: '0', changeCommitment: ZERO,
  };
  const create = {
    chainId: 'trueopen-testnet-1', circuitVersion: 1, relayerAddress: addr(0x11), ownerPubkey: new Uint8Array(33).fill(2),
    initialBuilder: addr(0x22), refundOwnerBinding: CM, initialDeposit: '1000000', adminReserve: '50000', relayFee: '0', changeCommitment: ZERO,
  };

  it('refuses a circuit_version outside [1, 2^32 - 1] instead of wrapping it, and an empty chain_id', () => {
    for (const circuitVersion of [0, -1, 1.5, 2 ** 32, 2 ** 32 + 1, Number.NaN]) {
      expect(() => shieldMergeSplitBindingV1({ ...merge, circuitVersion }), String(circuitVersion)).toThrow(code('SDK_LOCAL_SHIELD_INVALID'));
      expect(() => shieldWithdrawBindingV1({ ...withdraw, circuitVersion })).toThrow(code('SDK_LOCAL_SHIELD_INVALID'));
      expect(() => shieldDepositSessionBindingV1({ ...deposit, circuitVersion })).toThrow(code('SDK_LOCAL_SHIELD_INVALID'));
      expect(() => shieldCreateSessionBindingV1({ ...create, circuitVersion })).toThrow(code('SDK_LOCAL_SHIELD_INVALID'));
    }
    expect(() => shieldMergeSplitBindingV1({ ...merge, circuitVersion: 0xffff_ffff })).not.toThrow();
    expect(() => shieldMergeSplitBindingV1({ ...merge, chainId: '' })).toThrow(code('SDK_LOCAL_SHIELD_INVALID'));
    expect(() => shieldWithdrawBindingV1({ ...withdraw, chainId: '' })).toThrow(code('SDK_LOCAL_SHIELD_INVALID'));
    expect(() => shieldDepositSessionBindingV1({ ...deposit, chainId: '' })).toThrow(code('SDK_LOCAL_SHIELD_INVALID'));
    expect(() => shieldCreateSessionBindingV1({ ...create, chainId: '' })).toThrow(code('SDK_LOCAL_SHIELD_INVALID'));
    expect(() => shieldRefundSaltV1('', `0x${'aa'.repeat(32)}`, 1n)).toThrow(code('SDK_LOCAL_SHIELD_INVALID'));
    expect(() => shieldRefundSaltV1('trueopen-testnet-1', `0x${'aa'.repeat(32)}`, 0n)).toThrow(code('SDK_LOCAL_SHIELD_INVALID'));
  });

  it('merge-split: needs a nonzero output, empty memos for zero outputs, and memo count 0 or one per output', () => {
    expect(() => shieldMergeSplitBindingV1({ ...merge, outputCommitments: [] })).toThrow(/nonzero/);
    expect(() => shieldMergeSplitBindingV1({ ...merge, outputCommitments: [ZERO, ZERO] })).toThrow(/nonzero/);
    expect(() => shieldMergeSplitBindingV1({ ...merge, encryptedMemos: [new Uint8Array([1])] })).toThrow(/encrypted_memos/);
    expect(() => shieldMergeSplitBindingV1({ ...merge, encryptedMemos: [new Uint8Array([1]), new Uint8Array([2])] })).toThrow(/all-zero/);
    expect(() => shieldMergeSplitBindingV1({ ...merge, outputCommitments: [CM, new Uint8Array(32).fill(0xff)] })).toThrow(code('SDK_LOCAL_SHIELD_INVALID_FR'));
  });

  it('merge-split with memos omitted binds a zero-count memo frame', () => {
    const omitted = shieldMergeSplitBindingV1({ ...merge, outputCommitments: [CM, CM2] });
    expect(toHex(shieldMergeSplitBindingV1({ ...merge, outputCommitments: [CM, CM2], encryptedMemos: [] }).digest)).toBe(toHex(omitted.digest));
    const emptyPerOutput = shieldMergeSplitBindingV1({ ...merge, outputCommitments: [CM, CM2], encryptedMemos: [new Uint8Array(0), new Uint8Array(0)] });
    expect(toHex(emptyPerOutput.digest)).not.toBe(toHex(omitted.digest));
    // The last top-level field is FRAME_V1(u32_be(0)): u64_be(4) || 00000000.
    expect(toHex(omitted.preimage.slice(-20))).toBe(`${'0000000000000c'.padStart(16, '0')}${'0000000000000004'}00000000`);
  });

  it('withdraw: a direct withdrawal (signer == recipient) carries no relay fee', () => {
    expect(() => shieldWithdrawBindingV1({ ...withdraw, signerAddress: addr(0x33) })).toThrow(/relay_fee must be 0/);
    expect(() => shieldWithdrawBindingV1({ ...withdraw, signerAddress: addr(0x33), relayFee: '0' })).not.toThrow();
    expect(() => shieldWithdrawBindingV1({ ...withdraw, relayFee: '18446744073709551616' })).toThrow(code('SDK_LOCAL_SHIELD_INVALID'));
  });
});

describe('MsgDepositShield / MsgWithdrawShield protobuf bytes', () => {
  const depositor = addr(0x33);
  const withdraw = {
    signerAddress: addr(0x11),
    recipientAddress: depositor,
    circuitVersion: 0xffff_ffff,
    proof: new Uint8Array(128).fill(0x80),
    merkleRoot: fr(V.merkle.roots[8]!),
    nullifiers: [fr(V.merkle.leaves[5]!), fr(V.merkle.leaves[6]!)],
    changeCommitment: CM,
    withdrawAmount: '10000000',
    relayFee: '2500',
    changeEncryptedMemo: new Uint8Array([9, 8, 7]),
  };

  it('decode through the generated shield.v1 schemas to the same field values', () => {
    const memo = new Uint8Array([1, 2, 3, 4]);
    const dep = fromBinary(MsgDepositShieldSchema, encodeMsgDepositShield({ depositorAddress: depositor, amount: '10000000', noteSecretCommitment: CM, encryptedMemo: memo }));
    expect(dep.depositorAddress).toBe(depositor);
    expect(dep.amount?.atomicUnits).toBe('10000000');
    expect(toHex(dep.noteSecretCommitment)).toBe(toHex(CM));
    expect(toHex(dep.encryptedMemo)).toBe(toHex(memo));

    const w = fromBinary(MsgWithdrawShieldSchema, encodeMsgWithdrawShield(withdraw));
    expect(w.signerAddress).toBe(withdraw.signerAddress);
    expect(w.recipientAddress).toBe(withdraw.recipientAddress);
    expect(w.circuitVersion).toBe(0xffff_ffff);
    expect(toHex(w.proof)).toBe(toHex(withdraw.proof));
    expect(toHex(w.merkleRoot)).toBe(toHex(withdraw.merkleRoot));
    expect(w.nullifiers.map(toHex)).toEqual(withdraw.nullifiers.map(toHex));
    expect(toHex(w.changeCommitment)).toBe(toHex(CM));
    expect(w.withdrawAmount?.atomicUnits).toBe('10000000');
    expect(w.relayFee?.atomicUnits).toBe('2500');
    expect(toHex(w.changeEncryptedMemo)).toBe('090807');
  });

  it('refuse what the chain would reject: zero denominations, a wrapped circuit_version, repeated nullifiers, a fee on a direct withdrawal', () => {
    expect(() => encodeMsgDepositShield({ depositorAddress: depositor, amount: '0', noteSecretCommitment: CM })).toThrow(/positive/);
    expect(() => encodeMsgDepositShield({ depositorAddress: depositor, amount: '18446744073709551616', noteSecretCommitment: CM })).toThrow(code('SDK_LOCAL_SHIELD_INVALID'));
    for (const bad of [
      { withdrawAmount: '0' },
      { circuitVersion: 2 ** 33 },
      { circuitVersion: 0 },
      { nullifiers: [CM, CM] },
      { nullifiers: [] },
      { signerAddress: depositor },
      { changeCommitment: ZERO },
      { proof: new Uint8Array(127) },
    ]) {
      expect(() => encodeMsgWithdrawShield({ ...withdraw, ...bad }), JSON.stringify(Object.keys(bad))).toThrow(code('SDK_LOCAL_SHIELD_INVALID'));
      expect(() => aminoMsgWithdrawShield({ ...withdraw, ...bad })).toThrow(code('SDK_LOCAL_SHIELD_INVALID'));
    }
    expect(() => encodeMsgWithdrawShield({ ...withdraw, signerAddress: depositor, relayFee: '0' })).not.toThrow();
  });
});
