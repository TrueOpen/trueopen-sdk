#!/usr/bin/env node
/**
 * Compiles the universal Phase 2 `shield_joinsplit_v2.circom` (`ShieldJoinSplitV2(32, 2, 2)`)
 * circuit with Circom v2.2.3, verifies the exact 10 public inputs against `SHIELD_OPT_V2_SPEC.md`,
 * runs a deterministic dev-only Phase 2 Groth16 setup over Perpetual Powers of Tau (`pot16`),
 * exports `circuits/shield/build/shield_joinsplit_v2.vk.bin` (canonical gnark-crypto format),
 * compares single-V2 bundle size against the 4-circuit V1 bundle, benchmarks `proveShieldFast`
 * (`worker_threads`) vs single-thread `snarkjs.groth16.fullProve`, and writes coherent
 * cross-language Groth16 V2 test vectors (`circuits/shield/testdata/real_groth16_v2_vectors.json`)
 * covering all 4 shielded actions at `circuit_version = 5`.
 *
 * WARNING: Dev Phase 2 zkeys use deterministic dev entropy and MUST NEVER be used with real funds.
 */
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as snarkjs from 'snarkjs';
import { bech32 } from '@scure/base';
import {
  SHIELD_MEMO_NOTE_KIND,
  SHIELD_V2_ACTION_KIND,
  SHIELD_V2_INPUT_COUNT,
  SHIELD_V2_OUTPUT_COUNT,
  SHIELD_V2_PUBLIC_INPUT_COUNT,
  ShieldMerkleTree,
  ShieldWalletScanner,
  addressToFrBytes,
  buildCreateSessionV2Witness,
  buildDepositSessionV2Witness,
  buildMergeSplitV2Witness,
  buildWithdrawV2Witness,
  bytesToBase64,
  bytesToCanonicalFr,
  deriveNoteCommitment,
  deriveNoteSecret,
  deriveNullifier,
  deriveOwnerBinding,
  deriveShieldKeys,
  deriveShieldViewingKey,
  encodeSnarkjsVkToGnarkBytes,
  encryptShieldMemo,
  hash32Text,
  isolatedOwnerKeyFromPrivateKey,
  proveShieldFast,
  proveShieldWithSnarkjs,
  shieldCreateSessionBindingV1,
  shieldDepositSessionBindingV1,
  shieldMergeSplitBindingV1,
  shieldRefundSaltV1,
  shieldWithdrawBindingV1,
  signIsolatedSessionOwnerProof,
  witnessNullifiersBytes,
} from '../../../dist/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const BUILD_DIR = path.join(ROOT, 'build');
const TESTDATA_DIR = path.join(ROOT, 'testdata');
const PTAU_CACHE = '/tmp/trueopen_ppot_0080_16.ptau';
const PTAU_URL = 'https://pse-trusted-setup-ppot.s3.eu-central-1.amazonaws.com/pot28_0080/ppot_0080_16.ptau';
const PTAU_SHA256 = 'ed3622a7c79b0b49aadd134ebbc5b77df8c8c59bccebdfd0d9bf2c1a51561cf9';

const V2_CIRCUIT = {
  name: 'shield_joinsplit_v2',
  version: 5,
  kind: 'UNIVERSAL_JOIN_SPLIT',
  inputCount: SHIELD_V2_INPUT_COUNT,
  outputCount: SHIELD_V2_OUTPUT_COUNT,
  publicInputCount: SHIELD_V2_PUBLIC_INPUT_COUNT,
};

const V1_CIRCUIT_NAMES = [
  'create_session_v1',
  'deposit_session_v1',
  'merge_split_v1',
  'withdraw_v1',
];

const EXPECTED_PUBLIC_SIGNAL_SYMBOLS = [
  'main.merkle_root',
  'main.nullifiers[0]',
  'main.nullifiers[1]',
  'main.out_commitments[0]',
  'main.out_commitments[1]',
  'main.public_outflow',
  'main.relay_fee',
  'main.ext_lock_fr',
  'main.action_kind',
  'main.binding_hash_fr',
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

function makeNonce12(tagByte) {
  return new Uint8Array(12).fill(tagByte);
}

function bech32Account(addr20) {
  return bech32.encode('trueopen', bech32.toWords(addr20));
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
  const circomBin = process.env.CIRCOM_BIN || path.join(process.env.HOME || '', '.local', 'bin', 'circom');
  const r1cs = path.join(BUILD_DIR, `${name}.r1cs`);
  const wasm = path.join(BUILD_DIR, `${name}_js`, `${name}.wasm`);
  const sym = path.join(BUILD_DIR, `${name}.sym`);
  const srcMtime = newestSourceMtimeMs(name);

  let compilerStdout = '';
  let recompiled = false;
  if (!fs.existsSync(r1cs) || !fs.existsSync(wasm) || !fs.existsSync(sym) || fs.statSync(r1cs).mtimeMs < srcMtime) {
    console.log(`[circom] compiling ${name}.circom`);
    compilerStdout = execFileSync(
      circomBin,
      [`${name}.circom`, '--r1cs', '--wasm', '--sym', '-l', 'node_modules', '-o', BUILD_DIR],
      { cwd: ROOT, encoding: 'utf8' },
    );
    process.stdout.write(compilerStdout);
    recompiled = true;
  } else {
    console.log(`[circom] reusing compiled ${name}`);
  }
  return { r1cs, wasm, sym, recompiled, compilerStdout };
}

function verifyPublicSignalSymbolOrder(symPath) {
  const lines = fs.readFileSync(symPath, 'utf8').split('\n').slice(0, 20);
  const byWitnessIdx = new Map();
  for (const line of lines) {
    if (!line.trim()) continue;
    const parts = line.trim().split(',');
    const witnessIdx = Number(parts[1]);
    const symName = parts[3];
    byWitnessIdx.set(witnessIdx, symName);
  }
  for (let i = 0; i < EXPECTED_PUBLIC_SIGNAL_SYMBOLS.length; i++) {
    const got = byWitnessIdx.get(i + 1);
    const want = EXPECTED_PUBLIC_SIGNAL_SYMBOLS[i];
    if (got !== want) {
      throw new Error(`Public signal index ${i} (witness #${i + 1}) mismatch: got ${got}, want ${want}`);
    }
  }
  console.log(`[sym] verified all 10 public input symbol indices [0..9] match SHIELD_OPT_V2_SPEC Section 2`);
}

async function ensureV1BundleStats(ptauPath) {
  let totalWasmBytes = 0;
  let totalZkeyBytes = 0;
  let totalVkBytes = 0;
  const perCircuit = [];

  for (const name of V1_CIRCUIT_NAMES) {
    const { r1cs, wasm, recompiled } = compileCircuit(name);
    const zkey0 = path.join(BUILD_DIR, `${name}_0000.zkey`);
    const zkeyFinal = path.join(BUILD_DIR, `${name}_final.zkey`);
    const vkBinPath = path.join(BUILD_DIR, `${name}.vk.bin`);

    if (recompiled || !fs.existsSync(zkeyFinal) || fs.statSync(zkeyFinal).mtimeMs < fs.statSync(r1cs).mtimeMs) {
      console.log(`[setup-v1] generating ${name}_final.zkey for bundle size comparison...`);
      await snarkjs.zKey.newZKey(r1cs, ptauPath, zkey0);
      await snarkjs.zKey.contribute(
        zkey0,
        zkeyFinal,
        `trueopen-dev-${name}`,
        `trueopen-dev-phase2-entropy-${name}-v1`,
      );
      fs.rmSync(zkey0, { force: true });
    }
    if (!fs.existsSync(vkBinPath)) {
      const vkJson = await snarkjs.zKey.exportVerificationKey(zkeyFinal);
      fs.writeFileSync(vkBinPath, encodeSnarkjsVkToGnarkBytes(vkJson).verifyingKey);
    }

    const r1csInfo = await snarkjs.r1cs.info(r1cs);
    const wasmBytes = fs.statSync(wasm).size;
    const zkeyBytes = fs.statSync(zkeyFinal).size;
    const vkBytes = fs.statSync(vkBinPath).size;
    totalWasmBytes += wasmBytes;
    totalZkeyBytes += zkeyBytes;
    totalVkBytes += vkBytes;
    perCircuit.push({
      name,
      totalR1csConstraints: r1csInfo.nConstraints,
      wasmBytes,
      zkeyBytes,
      bundleBytes: wasmBytes + zkeyBytes,
      vkBytes,
    });
  }

  return {
    perCircuit,
    totalWasmBytes,
    totalZkeyBytes,
    totalBundleBytes: totalWasmBytes + totalZkeyBytes,
    totalVkBytes,
  };
}

async function setupV2Circuit(ptauPath) {
  const { r1cs, wasm, sym, recompiled } = compileCircuit(V2_CIRCUIT.name);
  verifyPublicSignalSymbolOrder(sym);

  const r1csInfo = await snarkjs.r1cs.info(r1cs);
  const zkey0 = path.join(BUILD_DIR, `${V2_CIRCUIT.name}_0000.zkey`);
  const zkeyFinal = path.join(BUILD_DIR, `${V2_CIRCUIT.name}_final.zkey`);
  const vkJsonPath = path.join(BUILD_DIR, `${V2_CIRCUIT.name}_vk.json`);
  const vkBinPath = path.join(BUILD_DIR, `${V2_CIRCUIT.name}.vk.bin`);

  if (recompiled || !fs.existsSync(zkeyFinal) || fs.statSync(zkeyFinal).mtimeMs < fs.statSync(r1cs).mtimeMs) {
    console.log(`[setup-v2] Groth16 Phase 2 dev setup for ${V2_CIRCUIT.name}...`);
    await snarkjs.zKey.newZKey(r1cs, ptauPath, zkey0);
    await snarkjs.zKey.contribute(
      zkey0,
      zkeyFinal,
      `trueopen-dev-${V2_CIRCUIT.name}`,
      `trueopen-dev-phase2-entropy-${V2_CIRCUIT.name}-v1`,
    );
    fs.rmSync(zkey0, { force: true });
  } else {
    console.log(`[setup-v2] reusing existing ${V2_CIRCUIT.name}_final.zkey`);
  }

  const vkJson = await snarkjs.zKey.exportVerificationKey(zkeyFinal);
  fs.writeFileSync(vkJsonPath, JSON.stringify(vkJson, null, 2) + '\n');
  const encoded = encodeSnarkjsVkToGnarkBytes(vkJson);
  if (encoded.publicInputCount !== V2_CIRCUIT.publicInputCount) {
    throw new Error(
      `${V2_CIRCUIT.name}: expected ${V2_CIRCUIT.publicInputCount} public inputs, got ${encoded.publicInputCount}`,
    );
  }
  fs.writeFileSync(vkBinPath, encoded.verifyingKey);
  const wasmBytes = fs.statSync(wasm).size;
  const zkeyBytes = fs.statSync(zkeyFinal).size;
  console.log(
    `[vk] ${V2_CIRCUIT.name}: publicInputs=${encoded.publicInputCount} vkBytes=${encoded.verifyingKey.length} sha256=${hex(encoded.verifyingKeyHash)}`,
  );
  console.log(
    `[size] ${V2_CIRCUIT.name}: wasm=${(wasmBytes / 1024 / 1024).toFixed(2)} MiB (${wasmBytes} B), zkey=${(zkeyBytes / 1024 / 1024).toFixed(2)} MiB (${zkeyBytes} B), total=${((wasmBytes + zkeyBytes) / 1024 / 1024).toFixed(2)} MiB`,
  );
  return {
    ...V2_CIRCUIT,
    r1cs,
    wasm,
    zkeyFinal,
    vkJson,
    encoded,
    wasmBytes,
    zkeyBytes,
    totalR1csConstraints: r1csInfo.nConstraints,
    nWires: r1csInfo.nVars,
  };
}

function assertExpectedPublicSignals(label, gotSignals, expectedBigInts) {
  if (gotSignals.length !== 10 || expectedBigInts.length !== 10) {
    throw new Error(`${label}: expected 10 public signals, got ${gotSignals.length}`);
  }
  for (let i = 0; i < 10; i++) {
    const want = expectedBigInts[i].toString(10);
    if (gotSignals[i] !== want) {
      throw new Error(
        `${label}: publicSignals[${i}] (${EXPECTED_PUBLIC_SIGNAL_SYMBOLS[i]}) mismatch: got ${gotSignals[i]}, want ${want}`,
      );
    }
  }
}

async function main() {
  fs.mkdirSync(BUILD_DIR, { recursive: true });
  fs.mkdirSync(TESTDATA_DIR, { recursive: true });
  const ptauPath = ensurePtau();

  const v2 = await setupV2Circuit(ptauPath);
  const v1Stats = await ensureV1BundleStats(ptauPath);

  const v2BundleBytes = v2.wasmBytes + v2.zkeyBytes;
  const bundleReductionPct = ((1 - v2BundleBytes / v1Stats.totalBundleBytes) * 100).toFixed(2);
  console.log(
    `[bundle-comparison] V1 4-circuit bundle: ${(v1Stats.totalBundleBytes / 1024 / 1024).toFixed(2)} MiB (${v1Stats.totalBundleBytes} B) -> V2 universal bundle: ${(v2BundleBytes / 1024 / 1024).toFixed(2)} MiB (${v2BundleBytes} B) [-${bundleReductionPct}%]`,
  );

  // -------------------------------------------------------------------------
  // End-to-end coherent V2 lifecycle on chain_id = "node-simapp" (circuit_version = 5)
  // -------------------------------------------------------------------------
  const chainId = 'node-simapp';
  const circuitVersion = 5;
  const denominations = ['100000', '500000', '1000000', '5000000', '10000000', '50000000', '100000000'];
  const minDenomination = 100_000n;
  const adminReserve = 100_000n; // 0.10 USDC canonical IsolatedSessionAdminReserve
  const relayFeeMax = 50_000n; // 0.05 USDC standard max relay fee
  const standardRelayFee = 50_000n; // 0.05 USDC
  const dustSweepMaxRelayFee = relayFeeMax + (minDenomination - 1n); // 149,999 (0.149999 USDC)

  const depositorAddr = new Uint8Array(20).fill(0x33);
  const relayerAddr = new Uint8Array(20).fill(0x71);
  const initialBuilder = relayerAddr;
  const depositorBech32 = bech32Account(depositorAddr);
  const relayerBech32 = bech32Account(relayerAddr);

  const ownerPrivKey = new Uint8Array(32).fill(0x55);
  ownerPrivKey[0] = 0x15;
  const ownerKey = isolatedOwnerKeyFromPrivateKey(ownerPrivKey);
  const expectedSessionId = deriveSessionIdV1(ownerKey.addressBytes, 0);

  const sk = makeScalar(0x11);
  const keys = deriveShieldKeys(sk);
  const viewingKey = deriveShieldViewingKey(sk);

  const tree = new ShieldMerkleTree();
  const onChainLeavesForScanner = [];

  function recordInsertedLeaf(leafIndex, commitment, insertedHeight, memoBytes, refundProvenance) {
    onChainLeavesForScanner.push({
      leafIndex,
      noteCommitment: hash32Text(commitment),
      insertedHeight,
      encryptedMemoBase64: memoBytes && memoBytes.length > 0 ? bytesToBase64(memoBytes) : '',
      ...(refundProvenance ? { refundProvenance } : {}),
    });
  }

  // --- Deposits 0 & 1: 10 USDC (10,000,000) + 1 USDC (1,000,000) ---
  const dep0Amount = 10_000_000n;
  const dep0Rho = makeScalar(0x21);
  const dep0Secret = deriveNoteSecret(keys.pk, dep0Rho);
  const dep0OwnerBinding = deriveOwnerBinding(depositorAddr, dep0Secret);
  const dep0Cm = deriveNoteCommitment(dep0Amount, dep0OwnerBinding);
  const dep0Memo = encryptShieldMemo(
    viewingKey,
    { noteKind: SHIELD_MEMO_NOTE_KIND.DEPOSIT, amount: dep0Amount, rho: dep0Rho },
    makeNonce12(0x01),
  );
  const dep0Leaf = tree.insert(dep0Cm).leafIndex; // leaf 0
  recordInsertedLeaf(dep0Leaf, dep0Cm, 10n, dep0Memo);

  const dep1Amount = 1_000_000n;
  const dep1Rho = makeScalar(0x22);
  const dep1Secret = deriveNoteSecret(keys.pk, dep1Rho);
  const dep1OwnerBinding = deriveOwnerBinding(depositorAddr, dep1Secret);
  const dep1Cm = deriveNoteCommitment(dep1Amount, dep1OwnerBinding);
  const dep1Memo = encryptShieldMemo(
    viewingKey,
    { noteKind: SHIELD_MEMO_NOTE_KIND.DEPOSIT, amount: dep1Amount, rho: dep1Rho },
    makeNonce12(0x02),
  );
  const dep1Leaf = tree.insert(dep1Cm).leafIndex; // leaf 1
  recordInsertedLeaf(dep1Leaf, dep1Cm, 11n, dep1Memo);

  const rootAfterDeposits = tree.root;

  // --- Action 1: CREATE_SESSION spending 2 notes (10 USDC + 1 USDC = 11 USDC) ---
  // 11,000,000 = 10,000,000 initial_deposit + 100,000 admin_reserve + 50,000 relay_fee + 850,000 change
  const createInitialDeposit = 10_000_000n;
  const createChangeAmount = 850_000n;
  const createChangeRho = makeScalar(0x31);
  const createChangeCm = deriveNoteCommitment(
    createChangeAmount,
    deriveOwnerBinding(depositorAddr, deriveNoteSecret(keys.pk, createChangeRho)),
  );
  const refundRho = makeScalar(0x32);
  const refundOwnerBinding = deriveOwnerBinding(depositorAddr, deriveNoteSecret(keys.pk, refundRho));
  const createChangeMemo = encryptShieldMemo(
    viewingKey,
    { noteKind: SHIELD_MEMO_NOTE_KIND.CHANGE, amount: createChangeAmount, rho: createChangeRho },
    makeNonce12(0x03),
  );
  // Session refund memo pre-committed at session creation (amount = 0n placeholder; actual refund amounts come from payouts).
  const refundMemo = encryptShieldMemo(
    viewingKey,
    { noteKind: SHIELD_MEMO_NOTE_KIND.REFUND, amount: 0n, rho: refundRho },
    makeNonce12(0x04),
  );
  const ownerProof = signIsolatedSessionOwnerProof(ownerKey.privateKey, {
    chainId,
    ownerPubkey: ownerKey.compressedPublicKey,
    funder: { kind: 'SHIELD_POOL' },
    refundTarget: { kind: 'SHIELD_NOTE', noteCommitment: hash32Text(refundOwnerBinding) },
    initialBuilder: relayerBech32,
    initialDeposit: createInitialDeposit.toString(10),
    adminReserve: adminReserve.toString(10),
  });

  const createNf0 = deriveNullifier(keys.nk, dep0Rho, dep0Leaf);
  const createNf1 = deriveNullifier(keys.nk, dep1Rho, dep1Leaf);
  const createBind = shieldCreateSessionBindingV1({
    chainId,
    circuitVersion,
    relayerAddress: relayerAddr,
    ownerPubkey: ownerKey.compressedPublicKey,
    initialBuilder,
    refundOwnerBinding,
    initialDeposit: createInitialDeposit,
    adminReserve,
    relayFee: standardRelayFee,
    changeCommitment: createChangeCm,
    changeEncryptedMemo: createChangeMemo,
    refundEncryptedMemo: refundMemo,
  });
  const createWitness = buildCreateSessionV2Witness({
    sk,
    depositAddress: depositorAddr,
    merkleRoot: rootAfterDeposits,
    inputs: [
      { amount: dep0Amount, rho: dep0Rho, leafIndex: dep0Leaf, pathElements: tree.proof(dep0Leaf).pathElements, nullifier: createNf0 },
      { amount: dep1Amount, rho: dep1Rho, leafIndex: dep1Leaf, pathElements: tree.proof(dep1Leaf).pathElements, nullifier: createNf1 },
    ],
    initialDeposit: createInitialDeposit,
    adminReserve,
    relayFee: standardRelayFee,
    changeAmount: createChangeAmount,
    changeRho: createChangeRho,
    changeCommitment: createChangeCm,
    refundRho,
    refundOwnerBinding,
    bindingHashFr: createBind.fr253,
  });

  const tSingle0 = Date.now();
  const createSingleThreadRes = await proveShieldWithSnarkjs(snarkjs.groth16, createWitness, v2.wasm, v2.zkeyFinal);
  const singleThreadProveMs = Date.now() - tSingle0;

  const createRes = await proveShieldFast(createWitness, v2.wasm, v2.zkeyFinal, { useWorkerThread: true });
  console.log(
    `[prove] CREATE_SESSION (2-in: 10+1 USDC -> 10 USDC session + 0.10 reserve + 0.05 fee + 0.85 change): singleThread=${singleThreadProveMs}ms, fast(${createRes.backend})=${createRes.durationMs}ms`,
  );
  if (!(await snarkjs.groth16.verify(v2.vkJson, [...createRes.publicSignals], createRes.rawProof))) {
    throw new Error('CREATE_SESSION V2 snarkjs self-verify failed');
  }
  assertExpectedPublicSignals('CREATE_SESSION', createRes.publicSignals, [
    bytesToCanonicalFr(rootAfterDeposits),
    bytesToCanonicalFr(createNf0),
    bytesToCanonicalFr(createNf1),
    bytesToCanonicalFr(createChangeCm),
    0n,
    createInitialDeposit + adminReserve,
    standardRelayFee,
    bytesToCanonicalFr(refundOwnerBinding),
    BigInt(SHIELD_V2_ACTION_KIND.CREATE_SESSION),
    bytesToCanonicalFr(createBind.fr253),
  ]);

  const createChangeLeaf = tree.insert(createChangeCm).leafIndex; // leaf 2 (850,000)
  recordInsertedLeaf(createChangeLeaf, createChangeCm, 25n, createChangeMemo);
  const rootAfterCreate = tree.root;

  // --- Simulated On-Chain Session Refund #1 (payout_seq = 1, amount = 423,500) ---
  const refund1Amount = 423_500n;
  const refund1Salt = shieldRefundSaltV1(chainId, expectedSessionId, 1n).fr253;
  const refund1Cm = deriveNoteCommitment(refund1Amount, refundOwnerBinding, refund1Salt);
  const refund1Leaf = tree.insert(refund1Cm).leafIndex; // leaf 3 (423,500)
  recordInsertedLeaf(refund1Leaf, refund1Cm, 35n, refundMemo, {
    sessionId: hash32Text(expectedSessionId),
    payoutSeq: 1n,
  });
  const rootAfterRefund1 = tree.root;

  // --- Action 2: DEPOSIT_SESSION spending 2 notes (change note 850,000 + refund note 423,500 = 1,273,500) ---
  // 1,273,500 = 1,000,000 deposit_amount (1 USDC top-up) + 50,000 relay_fee + 223,500 change
  const depSessAmount = 1_000_000n;
  const depSessChangeAmount = 223_500n;
  const depSessChangeRho = makeScalar(0x41);
  const depSessChangeCm = deriveNoteCommitment(
    depSessChangeAmount,
    deriveOwnerBinding(depositorAddr, deriveNoteSecret(keys.pk, depSessChangeRho)),
  );
  const depSessChangeMemo = encryptShieldMemo(
    viewingKey,
    { noteKind: SHIELD_MEMO_NOTE_KIND.CHANGE, amount: depSessChangeAmount, rho: depSessChangeRho },
    makeNonce12(0x05),
  );
  const depSessNf0 = deriveNullifier(keys.nk, createChangeRho, createChangeLeaf);
  const depSessNf1 = deriveNullifier(keys.nk, refundRho, refund1Leaf);
  const depSessBind = shieldDepositSessionBindingV1({
    chainId,
    circuitVersion,
    relayerAddress: relayerAddr,
    sessionId: expectedSessionId,
    refundOwnerBinding,
    depositAmount: depSessAmount,
    relayFee: standardRelayFee,
    changeCommitment: depSessChangeCm,
    changeEncryptedMemo: depSessChangeMemo,
  });
  const depSessWitness = buildDepositSessionV2Witness({
    sk,
    depositAddress: depositorAddr,
    merkleRoot: rootAfterRefund1,
    inputs: [
      {
        amount: createChangeAmount,
        rho: createChangeRho,
        leafIndex: createChangeLeaf,
        pathElements: tree.proof(createChangeLeaf).pathElements,
        nullifier: depSessNf0,
      },
      {
        amount: refund1Amount,
        rho: refundRho,
        salt: refund1Salt,
        leafIndex: refund1Leaf,
        pathElements: tree.proof(refund1Leaf).pathElements,
        nullifier: depSessNf1,
      },
    ],
    depositAmount: depSessAmount,
    relayFee: standardRelayFee,
    changeAmount: depSessChangeAmount,
    changeRho: depSessChangeRho,
    changeCommitment: depSessChangeCm,
    refundRho,
    refundOwnerBinding,
    bindingHashFr: depSessBind.fr253,
  });
  const depSessRes = await proveShieldFast(depSessWitness, v2.wasm, v2.zkeyFinal, { useWorkerThread: true });
  console.log(
    `[prove] DEPOSIT_SESSION (2-in: change + refund -> 1 USDC top-up): fast(${depSessRes.backend})=${depSessRes.durationMs}ms`,
  );
  if (!(await snarkjs.groth16.verify(v2.vkJson, [...depSessRes.publicSignals], depSessRes.rawProof))) {
    throw new Error('DEPOSIT_SESSION V2 snarkjs self-verify failed');
  }
  assertExpectedPublicSignals('DEPOSIT_SESSION', depSessRes.publicSignals, [
    bytesToCanonicalFr(rootAfterRefund1),
    bytesToCanonicalFr(depSessNf0),
    bytesToCanonicalFr(depSessNf1),
    bytesToCanonicalFr(depSessChangeCm),
    0n,
    depSessAmount,
    standardRelayFee,
    bytesToCanonicalFr(refundOwnerBinding),
    BigInt(SHIELD_V2_ACTION_KIND.DEPOSIT_SESSION),
    bytesToCanonicalFr(depSessBind.fr253),
  ]);

  const depSessChangeLeaf = tree.insert(depSessChangeCm).leafIndex; // leaf 4 (223,500)
  recordInsertedLeaf(depSessChangeLeaf, depSessChangeCm, 50n, depSessChangeMemo);
  const rootAfterDepSess = tree.root;

  // --- Simulated On-Chain Session Final Close Refund #2 (payout_seq = 2, amount = 1,209,999 including reclaimed admin_reserve) ---
  const refund2Amount = 1_209_999n;
  const refund2Salt = shieldRefundSaltV1(chainId, expectedSessionId, 2n).fr253;
  const refund2Cm = deriveNoteCommitment(refund2Amount, refundOwnerBinding, refund2Salt);
  const refund2Leaf = tree.insert(refund2Cm).leafIndex; // leaf 5 (1,209,999)
  recordInsertedLeaf(refund2Leaf, refund2Cm, 65n, refundMemo, {
    sessionId: hash32Text(expectedSessionId),
    payoutSeq: 2n,
  });
  const rootAfterRefund2 = tree.root;

  // --- Action 3a: MERGE_SPLIT (2-in-2-out) spending leaf 4 (223,500) + leaf 5 (1,209,999) = 1,433,499 ---
  // 1,433,499 = 849,999 out[0] + 533,500 out[1] + 50,000 relay_fee
  const msOut0Amount = 849_999n;
  const msOut1Amount = 533_500n;
  const msOut0Rho = makeScalar(0x51);
  const msOut1Rho = makeScalar(0x52);
  const msOut0Cm = deriveNoteCommitment(
    msOut0Amount,
    deriveOwnerBinding(depositorAddr, deriveNoteSecret(keys.pk, msOut0Rho)),
  );
  const msOut1Cm = deriveNoteCommitment(
    msOut1Amount,
    deriveOwnerBinding(depositorAddr, deriveNoteSecret(keys.pk, msOut1Rho)),
  );
  const msMemo0 = encryptShieldMemo(
    viewingKey,
    { noteKind: SHIELD_MEMO_NOTE_KIND.MERGE_SPLIT, amount: msOut0Amount, rho: msOut0Rho },
    makeNonce12(0x06),
  );
  const msMemo1 = encryptShieldMemo(
    viewingKey,
    { noteKind: SHIELD_MEMO_NOTE_KIND.MERGE_SPLIT, amount: msOut1Amount, rho: msOut1Rho },
    makeNonce12(0x07),
  );
  const msNf0 = deriveNullifier(keys.nk, depSessChangeRho, depSessChangeLeaf);
  const msNf1 = deriveNullifier(keys.nk, refundRho, refund2Leaf);
  const msBind = shieldMergeSplitBindingV1({
    chainId,
    circuitVersion,
    relayerAddress: relayerAddr,
    outputCommitments: [msOut0Cm, msOut1Cm],
    relayFee: standardRelayFee,
    encryptedMemos: [msMemo0, msMemo1],
  });
  const msWitness = buildMergeSplitV2Witness({
    sk,
    depositAddress: depositorAddr,
    merkleRoot: rootAfterRefund2,
    inputs: [
      {
        amount: depSessChangeAmount,
        rho: depSessChangeRho,
        leafIndex: depSessChangeLeaf,
        pathElements: tree.proof(depSessChangeLeaf).pathElements,
        nullifier: msNf0,
      },
      {
        amount: refund2Amount,
        rho: refundRho,
        salt: refund2Salt,
        leafIndex: refund2Leaf,
        pathElements: tree.proof(refund2Leaf).pathElements,
        nullifier: msNf1,
      },
    ],
    outputs: [
      { amount: msOut0Amount, rho: msOut0Rho, commitment: msOut0Cm },
      { amount: msOut1Amount, rho: msOut1Rho, commitment: msOut1Cm },
    ],
    relayFee: standardRelayFee,
    bindingHashFr: msBind.fr253,
  });
  const msRes = await proveShieldFast(msWitness, v2.wasm, v2.zkeyFinal, { useWorkerThread: true });
  console.log(
    `[prove] MERGE_SPLIT (2-in-2-out): fast(${msRes.backend})=${msRes.durationMs}ms`,
  );
  if (!(await snarkjs.groth16.verify(v2.vkJson, [...msRes.publicSignals], msRes.rawProof))) {
    throw new Error('MERGE_SPLIT 2-in-2-out V2 snarkjs self-verify failed');
  }
  assertExpectedPublicSignals('MERGE_SPLIT_2IN2OUT', msRes.publicSignals, [
    bytesToCanonicalFr(rootAfterRefund2),
    bytesToCanonicalFr(msNf0),
    bytesToCanonicalFr(msNf1),
    bytesToCanonicalFr(msOut0Cm),
    bytesToCanonicalFr(msOut1Cm),
    0n,
    standardRelayFee,
    0n,
    BigInt(SHIELD_V2_ACTION_KIND.MERGE_SPLIT),
    bytesToCanonicalFr(msBind.fr253),
  ]);

  const msLeaf0 = tree.insert(msOut0Cm).leafIndex; // leaf 6 (849,999)
  recordInsertedLeaf(msLeaf0, msOut0Cm, 80n, msMemo0);
  const msLeaf1 = tree.insert(msOut1Cm).leafIndex; // leaf 7 (533,500)
  recordInsertedLeaf(msLeaf1, msOut1Cm, 80n, msMemo1);
  const rootAfterMergeSplit2In2Out = tree.root;

  // --- Action 3b: MERGE_SPLIT (1-in-2-out with auto-synthesized dummy slot 1) spending leaf 6 (849,999) ---
  // 849,999 + 0 = 249,999 out[0] + 550,000 out[1] + 50,000 relay_fee
  const splitOut0Amount = 249_999n;
  const splitOut1Amount = 550_000n;
  const splitOut0Rho = makeScalar(0x61);
  const splitOut1Rho = makeScalar(0x62);
  const splitDummyRho = makeScalar(0x6f);
  const splitDummyLeafIndex = 0n;
  const splitOut0Cm = deriveNoteCommitment(
    splitOut0Amount,
    deriveOwnerBinding(depositorAddr, deriveNoteSecret(keys.pk, splitOut0Rho)),
  );
  const splitOut1Cm = deriveNoteCommitment(
    splitOut1Amount,
    deriveOwnerBinding(depositorAddr, deriveNoteSecret(keys.pk, splitOut1Rho)),
  );
  const splitMemo0 = encryptShieldMemo(
    viewingKey,
    { noteKind: SHIELD_MEMO_NOTE_KIND.MERGE_SPLIT, amount: splitOut0Amount, rho: splitOut0Rho },
    makeNonce12(0x08),
  );
  const splitMemo1 = encryptShieldMemo(
    viewingKey,
    { noteKind: SHIELD_MEMO_NOTE_KIND.MERGE_SPLIT, amount: splitOut1Amount, rho: splitOut1Rho },
    makeNonce12(0x09),
  );
  const splitNf0 = deriveNullifier(keys.nk, msOut0Rho, msLeaf0);
  const splitBind = shieldMergeSplitBindingV1({
    chainId,
    circuitVersion,
    relayerAddress: relayerAddr,
    outputCommitments: [splitOut0Cm, splitOut1Cm],
    relayFee: standardRelayFee,
    encryptedMemos: [splitMemo0, splitMemo1],
  });
  // Pass ONLY 1 real input note to exercise automatic dummy slot-1 synthesis!
  const splitWitness = buildMergeSplitV2Witness({
    sk,
    depositAddress: depositorAddr,
    merkleRoot: rootAfterMergeSplit2In2Out,
    inputs: [
      {
        amount: msOut0Amount,
        rho: msOut0Rho,
        leafIndex: msLeaf0,
        pathElements: tree.proof(msLeaf0).pathElements,
        nullifier: splitNf0,
      },
    ],
    outputs: [
      { amount: splitOut0Amount, rho: splitOut0Rho, commitment: splitOut0Cm },
      { amount: splitOut1Amount, rho: splitOut1Rho, commitment: splitOut1Cm },
    ],
    relayFee: standardRelayFee,
    bindingHashFr: splitBind.fr253,
    dummyRho: splitDummyRho,
    dummyLeafIndex: splitDummyLeafIndex,
  });
  const [splitExtractedNf0, splitExtractedDummyNf1] = witnessNullifiersBytes(splitWitness);
  const splitRes = await proveShieldFast(splitWitness, v2.wasm, v2.zkeyFinal, { useWorkerThread: true });
  console.log(
    `[prove] MERGE_SPLIT (1-in-2-out with dummy slot 1): fast(${splitRes.backend})=${splitRes.durationMs}ms`,
  );
  if (!(await snarkjs.groth16.verify(v2.vkJson, [...splitRes.publicSignals], splitRes.rawProof))) {
    throw new Error('MERGE_SPLIT 1-in-2-out dummy V2 snarkjs self-verify failed');
  }
  assertExpectedPublicSignals('MERGE_SPLIT_1IN2OUT', splitRes.publicSignals, [
    bytesToCanonicalFr(rootAfterMergeSplit2In2Out),
    bytesToCanonicalFr(splitExtractedNf0),
    bytesToCanonicalFr(splitExtractedDummyNf1),
    bytesToCanonicalFr(splitOut0Cm),
    bytesToCanonicalFr(splitOut1Cm),
    0n,
    standardRelayFee,
    0n,
    BigInt(SHIELD_V2_ACTION_KIND.MERGE_SPLIT),
    bytesToCanonicalFr(splitBind.fr253),
  ]);

  const splitLeaf0 = tree.insert(splitOut0Cm).leafIndex; // leaf 8 (249,999)
  recordInsertedLeaf(splitLeaf0, splitOut0Cm, 95n, splitMemo0);
  const splitLeaf1 = tree.insert(splitOut1Cm).leafIndex; // leaf 9 (550,000)
  recordInsertedLeaf(splitLeaf1, splitOut1Cm, 95n, splitMemo1);
  const rootAfterMergeSplit1In2Out = tree.root;

  // --- Action 4a & 4b: WITHDRAW Zero-Change Dust-Sweep Full Exits (proved in parallel across 2 worker_threads!) ---
  // 4a: 2-note Dust-Sweep Exit spending leaf 7 (533,500) + leaf 9 (550,000) = 1,083,500
  //     -> withdraw_amount = 1,000,000 (1 USDC), change_commitment = ZERO32, relay_fee = 83,500 (> 50,000 relay_max, <= 149,999 dust cap!)
  const wd2InWithdrawAmount = 1_000_000n;
  const wd2InDustSweepRelayFee = 83_500n;
  const wd2InNf0 = deriveNullifier(keys.nk, msOut1Rho, msLeaf1);
  const wd2InNf1 = deriveNullifier(keys.nk, splitOut1Rho, splitLeaf1);
  const wd2InBind = shieldWithdrawBindingV1({
    chainId,
    circuitVersion,
    signerAddress: relayerAddr,
    recipientAddress: depositorAddr,
    withdrawAmount: wd2InWithdrawAmount,
    relayFee: wd2InDustSweepRelayFee,
    changeCommitment: ZERO32,
  });
  const wd2InWitness = buildWithdrawV2Witness({
    sk,
    depositAddress: depositorAddr,
    recipientAddress: depositorAddr,
    merkleRoot: rootAfterMergeSplit1In2Out,
    inputs: [
      {
        amount: msOut1Amount,
        rho: msOut1Rho,
        leafIndex: msLeaf1,
        pathElements: tree.proof(msLeaf1).pathElements,
        nullifier: wd2InNf0,
      },
      {
        amount: splitOut1Amount,
        rho: splitOut1Rho,
        leafIndex: splitLeaf1,
        pathElements: tree.proof(splitLeaf1).pathElements,
        nullifier: wd2InNf1,
      },
    ],
    withdrawAmount: wd2InWithdrawAmount,
    relayFee: wd2InDustSweepRelayFee,
    changeAmount: 0n,
    changeCommitment: ZERO32,
    bindingHashFr: wd2InBind.fr253,
  });

  // 4b: 1-note + dummy-slot-1 exact-max-boundary Dust-Sweep Exit spending leaf 8 (249,999)
  //     -> withdraw_amount = 100,000 (0.10 USDC min_denomination), change_commitment = ZERO32,
  //        relay_fee = 149,999 (exact relay_max + min_denomination - 1 upper bound!), leaving 0 trapped dust!
  const wd1InWithdrawAmount = 100_000n;
  const wd1InDustSweepRelayFee = dustSweepMaxRelayFee; // 149,999
  const wd1InDummyRho = makeScalar(0x7f);
  const wd1InNf0 = deriveNullifier(keys.nk, splitOut0Rho, splitLeaf0);
  const wd1InBind = shieldWithdrawBindingV1({
    chainId,
    circuitVersion,
    signerAddress: relayerAddr,
    recipientAddress: depositorAddr,
    withdrawAmount: wd1InWithdrawAmount,
    relayFee: wd1InDustSweepRelayFee,
    changeCommitment: ZERO32,
  });
  const wd1InWitness = buildWithdrawV2Witness({
    sk,
    depositAddress: depositorAddr,
    recipientAddress: depositorAddr,
    merkleRoot: rootAfterMergeSplit1In2Out, // zero-change withdraw does not mutate tree root!
    inputs: [
      {
        amount: splitOut0Amount,
        rho: splitOut0Rho,
        leafIndex: splitLeaf0,
        pathElements: tree.proof(splitLeaf0).pathElements,
        nullifier: wd1InNf0,
      },
    ],
    withdrawAmount: wd1InWithdrawAmount,
    relayFee: wd1InDustSweepRelayFee,
    changeAmount: 0n,
    changeCommitment: ZERO32,
    bindingHashFr: wd1InBind.fr253,
    dummyRho: wd1InDummyRho,
    dummyLeafIndex: 1n,
  });
  const [, wd1InDummyNf1] = witnessNullifiersBytes(wd1InWitness);

  const tPar0 = Date.now();
  const [wd2InRes, wd1InRes] = await Promise.all([
    proveShieldFast(wd2InWitness, v2.wasm, v2.zkeyFinal, { useWorkerThread: true }),
    proveShieldFast(wd1InWitness, v2.wasm, v2.zkeyFinal, { useWorkerThread: true }),
  ]);
  const parallelTwoProofsWallMs = Date.now() - tPar0;
  console.log(
    `[prove-parallel] 2x WITHDRAW Dust-Sweep Full Exit proved concurrently via worker_threads in ${parallelTwoProofsWallMs}ms wall-clock (${(parallelTwoProofsWallMs / 2).toFixed(0)}ms effective/proof)`,
  );

  if (!(await snarkjs.groth16.verify(v2.vkJson, [...wd2InRes.publicSignals], wd2InRes.rawProof))) {
    throw new Error('WITHDRAW 2-in Dust-Sweep V2 snarkjs self-verify failed');
  }
  if (!(await snarkjs.groth16.verify(v2.vkJson, [...wd1InRes.publicSignals], wd1InRes.rawProof))) {
    throw new Error('WITHDRAW 1-in boundary Dust-Sweep V2 snarkjs self-verify failed');
  }

  const recipientFrBig = bytesToCanonicalFr(addressToFrBytes(depositorAddr));
  assertExpectedPublicSignals('WITHDRAW_DUST_SWEEP_2IN', wd2InRes.publicSignals, [
    bytesToCanonicalFr(rootAfterMergeSplit1In2Out),
    bytesToCanonicalFr(wd2InNf0),
    bytesToCanonicalFr(wd2InNf1),
    0n,
    0n,
    wd2InWithdrawAmount,
    wd2InDustSweepRelayFee,
    recipientFrBig,
    BigInt(SHIELD_V2_ACTION_KIND.WITHDRAW),
    bytesToCanonicalFr(wd2InBind.fr253),
  ]);
  assertExpectedPublicSignals('WITHDRAW_DUST_SWEEP_BOUNDARY_1IN', wd1InRes.publicSignals, [
    bytesToCanonicalFr(rootAfterMergeSplit1In2Out),
    bytesToCanonicalFr(wd1InNf0),
    bytesToCanonicalFr(wd1InDummyNf1),
    0n,
    0n,
    wd1InWithdrawAmount,
    wd1InDustSweepRelayFee,
    recipientFrBig,
    BigInt(SHIELD_V2_ACTION_KIND.WITHDRAW),
    bytesToCanonicalFr(wd1InBind.fr253),
  ]);

  // Verify ShieldWalletScanner recovers all 10 inserted leaves (including both session refunds!)
  // and reaches 0 remaining unspent balance after marking all spent nullifiers!
  const scanner = new ShieldWalletScanner({
    spendSecret: sk,
    depositAddress: depositorBech32,
    chainId,
    knownRefundAmounts: new Map([
      [`${hash32Text(expectedSessionId).toLowerCase()}:1`, refund1Amount],
      [`${hash32Text(expectedSessionId).toLowerCase()}:2`, refund2Amount],
    ]),
  });
  const scanRes = scanner.scanLeaves(onChainLeavesForScanner);
  if (scanRes.newlyDiscovered.length !== 10) {
    throw new Error(`scanner expected to recover all 10 lifecycle notes, got ${scanRes.newlyDiscovered.length}`);
  }
  for (const nf of [createNf0, createNf1, depSessNf0, depSessNf1, msNf0, msNf1, splitNf0, wd2InNf0, wd2InNf1, wd1InNf0]) {
    scanner.markNullifierSpent(nf);
  }
  if (scanner.getSpendableBalance() !== 0n) {
    throw new Error(`expected 0n unspent balance after full Dust-Sweep exit, got ${scanner.getSpendableBalance()}`);
  }
  console.log(`[scanner] verified 10/10 notes recovered (including 2 session refunds) and 0 trapped dust after full exit!`);

  const fixture = {
    schema: 'trueopen.shield.real_groth16_v2_vectors.v1',
    note: 'Generated from real Circom 2.2.3 ShieldJoinSplitV2(32, 2, 2) circuit and BN254 Groth16 proofs (dev Phase 2 key over PPoT pot16).',
    chain_id: chainId,
    denominations,
    min_denomination: minDenomination.toString(10),
    admin_reserve: adminReserve.toString(10),
    shield_relay_fee_max: relayFeeMax.toString(10),
    standard_relay_fee: standardRelayFee.toString(10),
    dust_sweep_max_relay_fee: dustSweepMaxRelayFee.toString(10),
    depositor_address_hex: hex(depositorAddr),
    depositor_address_bech32: depositorBech32,
    relayer_address_hex: hex(relayerAddr),
    relayer_address_bech32: relayerBech32,
    initial_builder_hex: hex(initialBuilder),
    initial_builder_bech32: relayerBech32,
    owner_privkey_hex: hex(ownerKey.privateKey),
    owner_pubkey_hex: hex(ownerKey.compressedPublicKey),
    owner_address_hex: hex(ownerKey.addressBytes),
    owner_address_bech32: ownerKey.address,
    owner_proof_signature_hex: hex(ownerProof.signature),
    expected_session_id_hex: hex(expectedSessionId),
    sk_hex: hex(sk),
    pk_hex: hex(keys.pk),
    nk_hex: hex(keys.nk),
    viewing_key_hex: hex(viewingKey),
    metrics: {
      circom_version: '2.2.3',
      non_linear_constraints: 21057,
      linear_constraints: 23416,
      total_r1cs_constraints: v2.totalR1csConstraints,
      wires: v2.nWires,
      v2_wasm_bytes: v2.wasmBytes,
      v2_zkey_bytes: v2.zkeyBytes,
      v2_bundle_bytes: v2BundleBytes,
      v1_4circuit_wasm_bytes: v1Stats.totalWasmBytes,
      v1_4circuit_zkey_bytes: v1Stats.totalZkeyBytes,
      v1_4circuit_bundle_bytes: v1Stats.totalBundleBytes,
      bundle_size_reduction_percent: Number(bundleReductionPct),
      single_thread_snarkjs_prove_ms: singleThreadProveMs,
      worker_thread_single_prove_ms: createRes.durationMs,
      worker_thread_parallel_2proofs_wall_ms: parallelTwoProofsWallMs,
      worker_thread_parallel_effective_ms_per_proof: Math.round(parallelTwoProofsWallMs / 2),
    },
    circuit: {
      name: v2.name,
      circuit_version: v2.version,
      kind: v2.kind,
      kind_enum: 'SHIELD_CIRCUIT_KIND_V1_UNIVERSAL_JOIN_SPLIT',
      kind_enum_number: 5,
      input_count: v2.inputCount,
      output_count: v2.outputCount,
      public_input_count: v2.publicInputCount,
      public_input_order: EXPECTED_PUBLIC_SIGNAL_SYMBOLS.map((s) => s.replace(/^main\./, '')),
      verifying_key_hex: hex(v2.encoded.verifyingKey),
      verifying_key_hash_hex: hex(v2.encoded.verifyingKeyHash),
    },
    deposits: [
      {
        leaf_index: Number(dep0Leaf),
        amount: dep0Amount.toString(10),
        note_secret_commitment_hex: hex(dep0Secret),
        encrypted_memo_hex: hex(dep0Memo),
        expected_note_commitment_hex: hex(dep0Cm),
      },
      {
        leaf_index: Number(dep1Leaf),
        amount: dep1Amount.toString(10),
        note_secret_commitment_hex: hex(dep1Secret),
        encrypted_memo_hex: hex(dep1Memo),
        expected_note_commitment_hex: hex(dep1Cm),
      },
    ],
    root_after_deposits_hex: hex(rootAfterDeposits),
    create_session_2in: {
      circuit_version: circuitVersion,
      action_kind: SHIELD_V2_ACTION_KIND.CREATE_SESSION,
      merkle_root_hex: hex(rootAfterDeposits),
      nullifiers_hex: [hex(createNf0), hex(createNf1)],
      initial_deposit: createInitialDeposit.toString(10),
      admin_reserve: adminReserve.toString(10),
      public_outflow: (createInitialDeposit + adminReserve).toString(10),
      relay_fee: standardRelayFee.toString(10),
      change_commitment_hex: hex(createChangeCm),
      change_encrypted_memo_hex: hex(createChangeMemo),
      refund_owner_binding_hex: hex(refundOwnerBinding),
      refund_encrypted_memo_hex: hex(refundMemo),
      owner_proof_signature_hex: hex(ownerProof.signature),
      binding_hash_fr_hex: hex(createBind.fr253),
      proof_hex: hex(createRes.proof),
      public_signals: createRes.publicSignals,
      expected_change_leaf_index: Number(createChangeLeaf),
      expected_new_root_hex: hex(rootAfterCreate),
    },
    session_refund_1: {
      payout_seq: 1,
      amount: refund1Amount.toString(10),
      refund_salt_fr_hex: hex(refund1Salt),
      expected_note_commitment_hex: hex(refund1Cm),
      expected_leaf_index: Number(refund1Leaf),
      expected_new_root_hex: hex(rootAfterRefund1),
    },
    deposit_session_2in: {
      circuit_version: circuitVersion,
      action_kind: SHIELD_V2_ACTION_KIND.DEPOSIT_SESSION,
      merkle_root_hex: hex(rootAfterRefund1),
      nullifiers_hex: [hex(depSessNf0), hex(depSessNf1)],
      session_id_hex: hex(expectedSessionId),
      deposit_amount: depSessAmount.toString(10),
      public_outflow: depSessAmount.toString(10),
      relay_fee: standardRelayFee.toString(10),
      change_commitment_hex: hex(depSessChangeCm),
      change_encrypted_memo_hex: hex(depSessChangeMemo),
      refund_owner_binding_hex: hex(refundOwnerBinding),
      binding_hash_fr_hex: hex(depSessBind.fr253),
      proof_hex: hex(depSessRes.proof),
      public_signals: depSessRes.publicSignals,
      expected_change_leaf_index: Number(depSessChangeLeaf),
      expected_new_root_hex: hex(rootAfterDepSess),
    },
    session_refund_2: {
      payout_seq: 2,
      amount: refund2Amount.toString(10),
      refund_salt_fr_hex: hex(refund2Salt),
      expected_note_commitment_hex: hex(refund2Cm),
      expected_leaf_index: Number(refund2Leaf),
      expected_new_root_hex: hex(rootAfterRefund2),
    },
    merge_split_2in_2out: {
      circuit_version: circuitVersion,
      action_kind: SHIELD_V2_ACTION_KIND.MERGE_SPLIT,
      merkle_root_hex: hex(rootAfterRefund2),
      nullifiers_hex: [hex(msNf0), hex(msNf1)],
      output_commitments_hex: [hex(msOut0Cm), hex(msOut1Cm)],
      encrypted_memos_hex: [hex(msMemo0), hex(msMemo1)],
      relay_fee: standardRelayFee.toString(10),
      binding_hash_fr_hex: hex(msBind.fr253),
      proof_hex: hex(msRes.proof),
      public_signals: msRes.publicSignals,
      expected_leaf_indices: [Number(msLeaf0), Number(msLeaf1)],
      expected_new_root_hex: hex(rootAfterMergeSplit2In2Out),
    },
    merge_split_1in_2out_dummy: {
      circuit_version: circuitVersion,
      action_kind: SHIELD_V2_ACTION_KIND.MERGE_SPLIT,
      merkle_root_hex: hex(rootAfterMergeSplit2In2Out),
      nullifiers_hex: [hex(splitExtractedNf0), hex(splitExtractedDummyNf1)],
      output_commitments_hex: [hex(splitOut0Cm), hex(splitOut1Cm)],
      encrypted_memos_hex: [hex(splitMemo0), hex(splitMemo1)],
      relay_fee: standardRelayFee.toString(10),
      binding_hash_fr_hex: hex(splitBind.fr253),
      proof_hex: hex(splitRes.proof),
      public_signals: splitRes.publicSignals,
      expected_leaf_indices: [Number(splitLeaf0), Number(splitLeaf1)],
      expected_new_root_hex: hex(rootAfterMergeSplit1In2Out),
    },
    withdraw_dust_sweep_2in: {
      circuit_version: circuitVersion,
      action_kind: SHIELD_V2_ACTION_KIND.WITHDRAW,
      signer_address_hex: hex(relayerAddr),
      recipient_address_hex: hex(depositorAddr),
      merkle_root_hex: hex(rootAfterMergeSplit1In2Out),
      nullifiers_hex: [hex(wd2InNf0), hex(wd2InNf1)],
      withdraw_amount: wd2InWithdrawAmount.toString(10),
      relay_fee: wd2InDustSweepRelayFee.toString(10),
      change_commitment_hex: hex(ZERO32),
      change_encrypted_memo_hex: '',
      binding_hash_fr_hex: hex(wd2InBind.fr253),
      proof_hex: hex(wd2InRes.proof),
      public_signals: wd2InRes.publicSignals,
      expected_new_root_hex: hex(rootAfterMergeSplit1In2Out),
    },
    withdraw_dust_sweep_boundary_1in_dummy: {
      circuit_version: circuitVersion,
      action_kind: SHIELD_V2_ACTION_KIND.WITHDRAW,
      signer_address_hex: hex(relayerAddr),
      recipient_address_hex: hex(depositorAddr),
      merkle_root_hex: hex(rootAfterMergeSplit1In2Out),
      nullifiers_hex: [hex(wd1InNf0), hex(wd1InDummyNf1)],
      withdraw_amount: wd1InWithdrawAmount.toString(10),
      relay_fee: wd1InDustSweepRelayFee.toString(10),
      change_commitment_hex: hex(ZERO32),
      change_encrypted_memo_hex: '',
      binding_hash_fr_hex: hex(wd1InBind.fr253),
      proof_hex: hex(wd1InRes.proof),
      public_signals: wd1InRes.publicSignals,
      expected_new_root_hex: hex(rootAfterMergeSplit1In2Out),
    },
  };

  const outPath = path.join(TESTDATA_DIR, 'real_groth16_v2_vectors.json');
  fs.writeFileSync(outPath, JSON.stringify(fixture, null, 2) + '\n');
  console.log(`[done] wrote ${outPath} (${fs.statSync(outPath).size} bytes)`);
  process.exit(0);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
