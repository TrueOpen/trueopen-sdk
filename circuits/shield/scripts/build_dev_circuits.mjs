#!/usr/bin/env node
/**
 * Compiles all 4 TrueOpen shielded pool Circom circuits, runs a deterministic
 * dev-only Phase 2 Groth16 setup against Perpetual Powers of Tau (pot16),
 * encodes canonical gnark-crypto verifying keys, and generates a coherent
 * end-to-end fixture of real BN254 Groth16 proofs for cross-language testing
 * between trueopen-sdk (snarkjs) and node x/shield (gnark-crypto).
 *
 * WARNING: Phase 2 zkeys generated here use deterministic dev entropy and MUST
 * NEVER be used with real funds. Production deployment requires a multi-party
 * Phase 2 ceremony and external circuit audit.
 */
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as snarkjs from 'snarkjs';
import { secp256k1 } from '@noble/curves/secp256k1';
import { keccak_256 } from '@noble/hashes/sha3';
import {
  ShieldMerkleTree,
  buildCreateSessionWitness,
  buildDepositSessionWitness,
  buildMergeSplitWitness,
  buildWithdrawWitness,
  deriveNoteCommitment,
  deriveNoteSecret,
  deriveNullifier,
  deriveOwnerBinding,
  deriveShieldKeys,
  encodeSnarkjsVkToGnarkBytes,
  proveShieldWithSnarkjs,
  shieldCreateSessionBindingV1,
  shieldDepositSessionBindingV1,
  shieldMergeSplitBindingV1,
  shieldRefundSaltV1,
  shieldWithdrawBindingV1,
} from '../../../dist/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const BUILD_DIR = path.join(ROOT, 'build');
const TESTDATA_DIR = path.join(ROOT, 'testdata');
const PTAU_CACHE = '/tmp/trueopen_ppot_0080_16.ptau';
const PTAU_URL = 'https://pse-trusted-setup-ppot.s3.eu-central-1.amazonaws.com/pot28_0080/ppot_0080_16.ptau';
const PTAU_SHA256 = 'ed3622a7c79b0b49aadd134ebbc5b77df8c8c59bccebdfd0d9bf2c1a51561cf9';

const CIRCUITS = [
  { name: 'create_session_v1', version: 1, kind: 'CREATE_SESSION', inputCount: 1, outputCount: 1, publicInputCount: 8 },
  { name: 'deposit_session_v1', version: 2, kind: 'DEPOSIT_SESSION', inputCount: 1, outputCount: 1, publicInputCount: 7 },
  { name: 'merge_split_v1', version: 3, kind: 'MERGE_SPLIT', inputCount: 2, outputCount: 2, publicInputCount: 7 },
  { name: 'withdraw_v1', version: 4, kind: 'WITHDRAW', inputCount: 1, outputCount: 1, publicInputCount: 7 },
];

const ZERO32 = new Uint8Array(32);

function hex(u8) {
  return Buffer.from(u8).toString('hex');
}

function makeScalar(tagByte) {
  const b = new Uint8Array(32).fill(tagByte);
  b[0] &= 0x1f;
  return b;
}

function sha256Concat(...parts) {
  const h = crypto.createHash('sha256');
  for (const p of parts) h.update(p);
  return new Uint8Array(h.digest());
}

function hFieldsV1(domain, fields) {
  const chunks = [];
  const domBytes = Buffer.from(domain, 'utf8');
  const lenBuf = Buffer.alloc(8);
  lenBuf.writeBigUInt64BE(BigInt(domBytes.length));
  chunks.push(lenBuf, domBytes);
  for (const f of fields) {
    const lb = Buffer.alloc(8);
    lb.writeBigUInt64BE(BigInt(f.length));
    chunks.push(lb, Buffer.from(f));
  }
  return sha256Concat(...chunks);
}

function deriveSessionIdV1(ownerAddr20, nonce) {
  const nonceBuf = Buffer.alloc(8);
  nonceBuf.writeBigUInt64BE(BigInt(nonce));
  return hFieldsV1('TRUEOPEN_SESSION_V1', [ownerAddr20, nonceBuf]);
}

function sha256File(filePath) {
  const h = crypto.createHash('sha256');
  h.update(fs.readFileSync(filePath));
  return h.digest('hex');
}

function ensurePtau() {
  if (!fs.existsSync(PTAU_CACHE) || fs.statSync(PTAU_CACHE).size <= 1_000_000) {
    console.log(`[ptau] downloading ${PTAU_URL} -> ${PTAU_CACHE}`);
    execFileSync('curl', ['-fsSL', PTAU_URL, '-o', PTAU_CACHE], { stdio: 'inherit' });
  } else {
    console.log(`[ptau] reusing cached ${PTAU_CACHE}`);
  }
  const actual = sha256File(PTAU_CACHE);
  if (actual !== PTAU_SHA256) {
    throw new Error(`ptau SHA-256 mismatch: got ${actual}, want ${PTAU_SHA256}`);
  }
  return PTAU_CACHE;
}

function newestSourceMtimeMs(name) {
  const commonMtime = fs.statSync(path.join(ROOT, 'shield_common.circom')).mtimeMs;
  const selfMtime = fs.statSync(path.join(ROOT, `${name}.circom`)).mtimeMs;
  return Math.max(commonMtime, selfMtime);
}

function compileCircuit(name) {
  const r1cs = path.join(BUILD_DIR, `${name}.r1cs`);
  const wasm = path.join(BUILD_DIR, `${name}_js`, `${name}.wasm`);
  const srcMtime = newestSourceMtimeMs(name);
  if (fs.existsSync(r1cs) && fs.existsSync(wasm) && fs.statSync(r1cs).mtimeMs >= srcMtime) {
    console.log(`[circom] reusing compiled ${name}`);
    return { r1cs, wasm, recompiled: false };
  }
  const circomBin = process.env.CIRCOM_BIN || path.join(process.env.HOME || '', '.local', 'bin', 'circom');
  console.log(`[circom] compiling ${name}.circom`);
  execFileSync(
    circomBin,
    [`${name}.circom`, '--r1cs', '--wasm', '--sym', '-l', 'node_modules', '-o', BUILD_DIR],
    { cwd: ROOT, stdio: 'inherit' },
  );
  return { r1cs, wasm, recompiled: true };
}

async function setupCircuit(c, ptauPath) {
  const { r1cs, wasm, recompiled } = compileCircuit(c.name);
  const zkey0 = path.join(BUILD_DIR, `${c.name}_0000.zkey`);
  const zkeyFinal = path.join(BUILD_DIR, `${c.name}_final.zkey`);
  const vkJsonPath = path.join(BUILD_DIR, `${c.name}_vk.json`);
  const vkBinPath = path.join(BUILD_DIR, `${c.name}.vk.bin`);

  if (recompiled || !fs.existsSync(zkeyFinal) || fs.statSync(zkeyFinal).mtimeMs < fs.statSync(r1cs).mtimeMs) {
    console.log(`[setup] Groth16 Phase 2 dev setup for ${c.name}...`);
    await snarkjs.zKey.newZKey(r1cs, ptauPath, zkey0);
    await snarkjs.zKey.contribute(
      zkey0,
      zkeyFinal,
      `trueopen-dev-${c.name}`,
      `trueopen-dev-phase2-entropy-${c.name}-v1`,
    );
    fs.rmSync(zkey0, { force: true });
  } else {
    console.log(`[setup] reusing existing ${c.name}_final.zkey`);
  }

  const vkJson = await snarkjs.zKey.exportVerificationKey(zkeyFinal);
  fs.writeFileSync(vkJsonPath, JSON.stringify(vkJson, null, 2) + '\n');
  const encoded = encodeSnarkjsVkToGnarkBytes(vkJson);
  if (encoded.publicInputCount !== c.publicInputCount) {
    throw new Error(`${c.name}: expected ${c.publicInputCount} public inputs, got ${encoded.publicInputCount}`);
  }
  fs.writeFileSync(vkBinPath, encoded.verifyingKey);
  console.log(
    `[vk] ${c.name}: publicInputs=${encoded.publicInputCount} vkBytes=${encoded.verifyingKey.length} sha256=${hex(encoded.verifyingKeyHash)}`,
  );
  return { ...c, wasm, zkeyFinal, vkJson, encoded };
}

async function main() {
  fs.mkdirSync(BUILD_DIR, { recursive: true });
  fs.mkdirSync(TESTDATA_DIR, { recursive: true });
  const ptauPath = ensurePtau();

  const built = {};
  for (const c of CIRCUITS) {
    built[c.name] = await setupCircuit(c, ptauPath);
  }

  // Build a complete, deterministic, on-chain-coherent shielded pool lifecycle on chain_id = "node-simapp".
  const chainId = 'node-simapp';
  const depositorAddr = new Uint8Array(20).fill(0x33);
  const relayerAddr = new Uint8Array(20).fill(0x71); // matches seedSessionBuilder in node/app tests
  const initialBuilder = relayerAddr;

  // Deterministic fresh isolated owner secp256k1 keypair (ethsecp256k1 address = keccak256(uncompressed[1:])[12:]).
  const ownerPrivKey = new Uint8Array(32).fill(0x55);
  ownerPrivKey[0] = 0x15;
  const ownerPubKeyCompressed = secp256k1.getPublicKey(ownerPrivKey, true);
  const ownerPubKeyUncompressed = secp256k1.getPublicKey(ownerPrivKey, false);
  const ownerAddr20 = keccak_256(ownerPubKeyUncompressed.slice(1)).slice(12);
  const expectedSessionId = deriveSessionIdV1(ownerAddr20, 0);

  const sk = makeScalar(0x11);
  const keys = deriveShieldKeys(sk);

  // Denominations used in test: [100_000, 500_000, 1_000_000], admin_reserve = 50_000, relay_fee = 1_000.
  const adminReserve = 50_000n;
  const relayFee = 1_000n;
  const tree = new ShieldMerkleTree();

  // --- Deposits 0 & 1 (1,000,000 each) ---
  const dep0Rho = makeScalar(0x21);
  const dep0Secret = deriveNoteSecret(keys.pk, dep0Rho);
  const dep0OwnerBinding = deriveOwnerBinding(depositorAddr, dep0Secret);
  const dep0Cm = deriveNoteCommitment(1_000_000n, dep0OwnerBinding);
  const dep0Leaf = tree.insert(dep0Cm).leafIndex;

  const dep1Rho = makeScalar(0x22);
  const dep1Secret = deriveNoteSecret(keys.pk, dep1Rho);
  const dep1OwnerBinding = deriveOwnerBinding(depositorAddr, dep1Secret);
  const dep1Cm = deriveNoteCommitment(1_000_000n, dep1OwnerBinding);
  const dep1Leaf = tree.insert(dep1Cm).leafIndex;

  const rootAfterDeposits = tree.root;

  // --- Proof 1: MergeSplit (2-in, 2-out) spending deposits 0 & 1 (2,000,000) -> 1,200,000 + 799,000 + 1,000 fee ---
  const msOut0Rho = makeScalar(0x31);
  const msOut0Cm = deriveNoteCommitment(1_200_000n, deriveOwnerBinding(depositorAddr, deriveNoteSecret(keys.pk, msOut0Rho)));
  const msOut1Rho = makeScalar(0x32);
  const msOut1Cm = deriveNoteCommitment(799_000n, deriveOwnerBinding(depositorAddr, deriveNoteSecret(keys.pk, msOut1Rho)));
  const msMemo0 = new Uint8Array([0xaa, 0x01]);
  const msMemo1 = new Uint8Array([0xaa, 0x02]);
  const msNf0 = deriveNullifier(keys.nk, dep0Rho, dep0Leaf);
  const msNf1 = deriveNullifier(keys.nk, dep1Rho, dep1Leaf);
  const msBind = shieldMergeSplitBindingV1({
    chainId,
    circuitVersion: 3,
    relayerAddress: relayerAddr,
    outputCommitments: [msOut0Cm, msOut1Cm],
    relayFee,
    encryptedMemos: [msMemo0, msMemo1],
  });
  const msWitness = buildMergeSplitWitness({
    sk,
    depositAddress: depositorAddr,
    merkleRoot: rootAfterDeposits,
    inputs: [
      { amount: 1_000_000n, rho: dep0Rho, leafIndex: dep0Leaf, pathElements: tree.proof(dep0Leaf).pathElements, nullifier: msNf0 },
      { amount: 1_000_000n, rho: dep1Rho, leafIndex: dep1Leaf, pathElements: tree.proof(dep1Leaf).pathElements, nullifier: msNf1 },
    ],
    outputs: [
      { amount: 1_200_000n, rho: msOut0Rho, commitment: msOut0Cm },
      { amount: 799_000n, rho: msOut1Rho, commitment: msOut1Cm },
    ],
    relayFee,
    bindingHashFr: msBind.fr253,
  });
  const t0 = Date.now();
  const msRes = await proveShieldWithSnarkjs(snarkjs.groth16, msWitness, built.merge_split_v1.wasm, built.merge_split_v1.zkeyFinal);
  console.log(`[prove] merge_split_v1 (2-in, 2-out) in ${Date.now() - t0} ms`);
  if (!(await snarkjs.groth16.verify(built.merge_split_v1.vkJson, [...msRes.publicSignals], msRes.rawProof))) {
    throw new Error('merge_split_v1 snarkjs self-verify failed');
  }
  const msLeaf0 = tree.insert(msOut0Cm).leafIndex; // leaf 2 (1,200,000)
  const msLeaf1 = tree.insert(msOut1Cm).leafIndex; // leaf 3 (799,000)
  const rootAfterMergeSplit = tree.root;

  // --- Proof 2: CreateShieldedSession (1-in, 1-change) spending leaf 2 (1,200,000) ---
  // 1,200,000 = 1,000,000 initial_deposit + 50,000 admin_reserve + 1,000 relay_fee + 149,000 change
  const createChangeRho = makeScalar(0x41);
  const createChangeCm = deriveNoteCommitment(149_000n, deriveOwnerBinding(depositorAddr, deriveNoteSecret(keys.pk, createChangeRho)));
  const refundRho = makeScalar(0x42);
  const refundOwnerBinding = deriveOwnerBinding(depositorAddr, deriveNoteSecret(keys.pk, refundRho));
  const createChangeMemo = new Uint8Array([0xbb, 0x01]);
  const refundMemo = new Uint8Array([0xbb, 0x02]);
  const createNf = deriveNullifier(keys.nk, msOut0Rho, msLeaf0);
  const createBind = shieldCreateSessionBindingV1({
    chainId,
    circuitVersion: 1,
    relayerAddress: relayerAddr,
    ownerPubkey: ownerPubKeyCompressed,
    initialBuilder,
    refundOwnerBinding,
    initialDeposit: 1_000_000n,
    adminReserve,
    relayFee,
    changeCommitment: createChangeCm,
    changeEncryptedMemo: createChangeMemo,
    refundEncryptedMemo: refundMemo,
  });
  const createWitness = buildCreateSessionWitness({
    sk,
    depositAddress: depositorAddr,
    merkleRoot: rootAfterMergeSplit,
    inputs: [
      { amount: 1_200_000n, rho: msOut0Rho, leafIndex: msLeaf0, pathElements: tree.proof(msLeaf0).pathElements, nullifier: createNf },
    ],
    initialDeposit: 1_000_000n,
    adminReserve,
    relayFee,
    changeAmount: 149_000n,
    changeRho: createChangeRho,
    changeCommitment: createChangeCm,
    refundRho,
    refundOwnerBinding,
    bindingHashFr: createBind.fr253,
  });
  const t1 = Date.now();
  const createRes = await proveShieldWithSnarkjs(snarkjs.groth16, createWitness, built.create_session_v1.wasm, built.create_session_v1.zkeyFinal);
  console.log(`[prove] create_session_v1 (1-in, 1-change) in ${Date.now() - t1} ms`);
  if (!(await snarkjs.groth16.verify(built.create_session_v1.vkJson, [...createRes.publicSignals], createRes.rawProof))) {
    throw new Error('create_session_v1 snarkjs self-verify failed');
  }
  const createChangeLeaf = tree.insert(createChangeCm).leafIndex; // leaf 4 (149,000)
  const rootAfterCreate = tree.root;

  // --- Proof 3: DepositShieldedSession (1-in, 1-change) spending leaf 3 (799,000) ---
  // 799,000 = 500,000 deposit_amount + 1,000 relay_fee + 298,000 change
  const depSessChangeRho = makeScalar(0x51);
  const depSessChangeCm = deriveNoteCommitment(298_000n, deriveOwnerBinding(depositorAddr, deriveNoteSecret(keys.pk, depSessChangeRho)));
  const depSessChangeMemo = new Uint8Array([0xcc, 0x01]);
  const depSessNf = deriveNullifier(keys.nk, msOut1Rho, msLeaf1);
  const depSessBind = shieldDepositSessionBindingV1({
    chainId,
    circuitVersion: 2,
    relayerAddress: relayerAddr,
    sessionId: expectedSessionId,
    refundOwnerBinding,
    depositAmount: 500_000n,
    relayFee,
    changeCommitment: depSessChangeCm,
    changeEncryptedMemo: depSessChangeMemo,
  });
  const depSessWitness = buildDepositSessionWitness({
    sk,
    depositAddress: depositorAddr,
    merkleRoot: rootAfterCreate,
    inputs: [
      { amount: 799_000n, rho: msOut1Rho, leafIndex: msLeaf1, pathElements: tree.proof(msLeaf1).pathElements, nullifier: depSessNf },
    ],
    depositAmount: 500_000n,
    relayFee,
    changeAmount: 298_000n,
    changeRho: depSessChangeRho,
    changeCommitment: depSessChangeCm,
    refundRho,
    refundOwnerBinding,
    bindingHashFr: depSessBind.fr253,
  });
  const t2 = Date.now();
  const depSessRes = await proveShieldWithSnarkjs(snarkjs.groth16, depSessWitness, built.deposit_session_v1.wasm, built.deposit_session_v1.zkeyFinal);
  console.log(`[prove] deposit_session_v1 (1-in, 1-change) in ${Date.now() - t2} ms`);
  if (!(await snarkjs.groth16.verify(built.deposit_session_v1.vkJson, [...depSessRes.publicSignals], depSessRes.rawProof))) {
    throw new Error('deposit_session_v1 snarkjs self-verify failed');
  }
  const depSessChangeLeaf = tree.insert(depSessChangeCm).leafIndex; // leaf 5 (298,000)
  const rootAfterDepSess = tree.root;

  // --- Proof 4: MergeSplit (1-real + 1-dummy split, 1-to-2) spending leaf 5 (298,000) + dummy 0 -> 200,000 + 97,000 + 1,000 fee ---
  const splitOut0Rho = makeScalar(0x61);
  const splitOut0Cm = deriveNoteCommitment(200_000n, deriveOwnerBinding(depositorAddr, deriveNoteSecret(keys.pk, splitOut0Rho)));
  const splitOut1Rho = makeScalar(0x62);
  const splitOut1Cm = deriveNoteCommitment(97_000n, deriveOwnerBinding(depositorAddr, deriveNoteSecret(keys.pk, splitOut1Rho)));
  const dummyRho = makeScalar(0x6f);
  const dummyLeafIndex = 99999n;
  const splitNf0 = deriveNullifier(keys.nk, depSessChangeRho, depSessChangeLeaf);
  const splitNfDummy = deriveNullifier(keys.nk, dummyRho, dummyLeafIndex);
  const splitBind = shieldMergeSplitBindingV1({
    chainId,
    circuitVersion: 3,
    relayerAddress: relayerAddr,
    outputCommitments: [splitOut0Cm, splitOut1Cm],
    relayFee,
    encryptedMemos: [],
  });
  const zeroPath = Array.from({ length: 32 }, () => ZERO32);
  const splitWitness = buildMergeSplitWitness({
    sk,
    depositAddress: depositorAddr,
    merkleRoot: rootAfterDepSess,
    inputs: [
      { amount: 298_000n, rho: depSessChangeRho, leafIndex: depSessChangeLeaf, pathElements: tree.proof(depSessChangeLeaf).pathElements, nullifier: splitNf0 },
      { amount: 0n, rho: dummyRho, leafIndex: dummyLeafIndex, pathElements: zeroPath, nullifier: splitNfDummy },
    ],
    outputs: [
      { amount: 200_000n, rho: splitOut0Rho, commitment: splitOut0Cm },
      { amount: 97_000n, rho: splitOut1Rho, commitment: splitOut1Cm },
    ],
    relayFee,
    bindingHashFr: splitBind.fr253,
  });
  const t3 = Date.now();
  const splitRes = await proveShieldWithSnarkjs(snarkjs.groth16, splitWitness, built.merge_split_v1.wasm, built.merge_split_v1.zkeyFinal);
  console.log(`[prove] merge_split_v1 (1-real + 1-dummy split) in ${Date.now() - t3} ms`);
  if (!(await snarkjs.groth16.verify(built.merge_split_v1.vkJson, [...splitRes.publicSignals], splitRes.rawProof))) {
    throw new Error('merge_split_v1 dummy-split snarkjs self-verify failed');
  }
  const splitLeaf0 = tree.insert(splitOut0Cm).leafIndex; // leaf 6 (200,000)
  const splitLeaf1 = tree.insert(splitOut1Cm).leafIndex; // leaf 7 (97,000)

  // --- Simulated on-chain session close refund note (payout_seq = 1, refund = 1,500,000) ---
  const refundSalt = shieldRefundSaltV1(chainId, expectedSessionId, 1n).fr253;
  const refundCm = deriveNoteCommitment(1_500_000n, refundOwnerBinding, refundSalt);
  const refundLeaf = tree.insert(refundCm).leafIndex; // leaf 8 (1,500,000 with nonzero refund_salt!)
  const rootAfterRefund = tree.root;

  // --- Proof 5: WithdrawShield (1-in, 1-change) spending the REAL on-chain refund note (leaf 8, nonzero refund_salt!) ---
  // 1,500,000 = 1,000,000 withdraw_amount + 1,000 relay_fee + 499,000 change (relayed by relayerAddr)
  const wdChangeRho = makeScalar(0x71);
  const wdChangeCm = deriveNoteCommitment(499_000n, deriveOwnerBinding(depositorAddr, deriveNoteSecret(keys.pk, wdChangeRho)));
  const wdChangeMemo = new Uint8Array([0xdd, 0x01]);
  const wdNf = deriveNullifier(keys.nk, refundRho, refundLeaf);
  const wdBind = shieldWithdrawBindingV1({
    chainId,
    circuitVersion: 4,
    signerAddress: relayerAddr,
    recipientAddress: depositorAddr,
    withdrawAmount: 1_000_000n,
    relayFee,
    changeCommitment: wdChangeCm,
    changeEncryptedMemo: wdChangeMemo,
  });
  const wdWitness = buildWithdrawWitness({
    sk,
    depositAddress: depositorAddr,
    merkleRoot: rootAfterRefund,
    inputs: [
      {
        amount: 1_500_000n,
        rho: refundRho,
        salt: refundSalt,
        leafIndex: refundLeaf,
        pathElements: tree.proof(refundLeaf).pathElements,
        nullifier: wdNf,
      },
    ],
    withdrawAmount: 1_000_000n,
    relayFee,
    changeAmount: 499_000n,
    changeRho: wdChangeRho,
    changeCommitment: wdChangeCm,
    bindingHashFr: wdBind.fr253,
  });
  const t4 = Date.now();
  const wdRes = await proveShieldWithSnarkjs(snarkjs.groth16, wdWitness, built.withdraw_v1.wasm, built.withdraw_v1.zkeyFinal);
  console.log(`[prove] withdraw_v1 (1-in refund note with nonzero salt, 1-change) in ${Date.now() - t4} ms`);
  if (!(await snarkjs.groth16.verify(built.withdraw_v1.vkJson, [...wdRes.publicSignals], wdRes.rawProof))) {
    throw new Error('withdraw_v1 snarkjs self-verify failed');
  }
  const wdChangeLeaf = tree.insert(wdChangeCm).leafIndex; // leaf 9 (499,000)
  const finalRoot = tree.root;

  const fixture = {
    schema: 'trueopen.shield.real_groth16_vectors.v1',
    note: 'Generated from real Circom 2.2.2 circuits and snarkjs BN254 Groth16 proofs (dev Phase 2 keys over PPoT pot16).',
    chain_id: chainId,
    denominations: ['100000', '500000', '1000000'],
    admin_reserve: adminReserve.toString(),
    relay_fee: relayFee.toString(),
    depositor_address_hex: hex(depositorAddr),
    relayer_address_hex: hex(relayerAddr),
    initial_builder_hex: hex(initialBuilder),
    owner_privkey_hex: hex(ownerPrivKey),
    owner_pubkey_hex: hex(ownerPubKeyCompressed),
    owner_address_hex: hex(ownerAddr20),
    expected_session_id_hex: hex(expectedSessionId),
    sk_hex: hex(sk),
    pk_hex: hex(keys.pk),
    nk_hex: hex(keys.nk),
    circuits: CIRCUITS.map((c) => ({
      name: c.name,
      circuit_version: c.version,
      kind: c.kind,
      input_count: c.inputCount,
      output_count: c.outputCount,
      public_input_count: c.publicInputCount,
      verifying_key_hex: hex(built[c.name].encoded.verifyingKey),
      verifying_key_hash_hex: hex(built[c.name].encoded.verifyingKeyHash),
    })),
    deposits: [
      {
        leaf_index: Number(dep0Leaf),
        amount: '1000000',
        note_secret_commitment_hex: hex(dep0Secret),
        expected_note_commitment_hex: hex(dep0Cm),
      },
      {
        leaf_index: Number(dep1Leaf),
        amount: '1000000',
        note_secret_commitment_hex: hex(dep1Secret),
        expected_note_commitment_hex: hex(dep1Cm),
      },
    ],
    root_after_deposits_hex: hex(rootAfterDeposits),
    merge_split: {
      circuit_version: 3,
      merkle_root_hex: hex(rootAfterDeposits),
      nullifiers_hex: [hex(msNf0), hex(msNf1)],
      output_commitments_hex: [hex(msOut0Cm), hex(msOut1Cm)],
      encrypted_memos_hex: [hex(msMemo0), hex(msMemo1)],
      relay_fee: relayFee.toString(),
      binding_hash_fr_hex: hex(msBind.fr253),
      proof_hex: hex(msRes.proof),
      public_signals: msRes.publicSignals,
      expected_leaf_indices: [Number(msLeaf0), Number(msLeaf1)],
      expected_new_root_hex: hex(rootAfterMergeSplit),
    },
    create_session: {
      circuit_version: 1,
      merkle_root_hex: hex(rootAfterMergeSplit),
      nullifiers_hex: [hex(createNf)],
      initial_deposit: '1000000',
      admin_reserve: adminReserve.toString(),
      relay_fee: relayFee.toString(),
      change_commitment_hex: hex(createChangeCm),
      change_encrypted_memo_hex: hex(createChangeMemo),
      refund_owner_binding_hex: hex(refundOwnerBinding),
      refund_encrypted_memo_hex: hex(refundMemo),
      binding_hash_fr_hex: hex(createBind.fr253),
      proof_hex: hex(createRes.proof),
      public_signals: createRes.publicSignals,
      expected_change_leaf_index: Number(createChangeLeaf),
      expected_new_root_hex: hex(rootAfterCreate),
    },
    deposit_session: {
      circuit_version: 2,
      merkle_root_hex: hex(rootAfterCreate),
      nullifiers_hex: [hex(depSessNf)],
      deposit_amount: '500000',
      relay_fee: relayFee.toString(),
      change_commitment_hex: hex(depSessChangeCm),
      change_encrypted_memo_hex: hex(depSessChangeMemo),
      binding_hash_fr_hex: hex(depSessBind.fr253),
      proof_hex: hex(depSessRes.proof),
      public_signals: depSessRes.publicSignals,
      expected_change_leaf_index: Number(depSessChangeLeaf),
      expected_new_root_hex: hex(rootAfterDepSess),
    },
    dummy_split: {
      circuit_version: 3,
      merkle_root_hex: hex(rootAfterDepSess),
      nullifiers_hex: [hex(splitNf0), hex(splitNfDummy)],
      output_commitments_hex: [hex(splitOut0Cm), hex(splitOut1Cm)],
      encrypted_memos_hex: [],
      relay_fee: relayFee.toString(),
      binding_hash_fr_hex: hex(splitBind.fr253),
      proof_hex: hex(splitRes.proof),
      public_signals: splitRes.publicSignals,
      expected_leaf_indices: [Number(splitLeaf0), Number(splitLeaf1)],
    },
    session_refund: {
      payout_seq: 1,
      amount: '1500000',
      refund_salt_fr_hex: hex(refundSalt),
      expected_note_commitment_hex: hex(refundCm),
      expected_leaf_index: Number(refundLeaf),
      expected_new_root_hex: hex(rootAfterRefund),
    },
    withdraw_refund: {
      circuit_version: 4,
      merkle_root_hex: hex(rootAfterRefund),
      nullifiers_hex: [hex(wdNf)],
      withdraw_amount: '1000000',
      relay_fee: relayFee.toString(),
      change_commitment_hex: hex(wdChangeCm),
      change_encrypted_memo_hex: hex(wdChangeMemo),
      binding_hash_fr_hex: hex(wdBind.fr253),
      proof_hex: hex(wdRes.proof),
      public_signals: wdRes.publicSignals,
      expected_change_leaf_index: Number(wdChangeLeaf),
      expected_new_root_hex: hex(finalRoot),
    },
  };

  const outPath = path.join(TESTDATA_DIR, 'real_groth16_vectors.json');
  fs.writeFileSync(outPath, JSON.stringify(fixture, null, 2) + '\n');
  console.log(`[done] wrote ${outPath} (${fs.statSync(outPath).size} bytes)`);
  process.exit(0);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
