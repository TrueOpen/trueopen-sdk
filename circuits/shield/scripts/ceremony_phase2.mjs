#!/usr/bin/env node
/**
 * Production Multi-Party Phase-2 Groth16 Trusted Setup Ceremony CLI for `ShieldJoinSplitV2`
 * (`shield_joinsplit_v2_bn254`, BN254).
 *
 * Subcommands:
 *   init       --r1cs <path> --ptau <path> --out-dir <dir> [--circuit-name <name>]
 *   contribute --dir <dir> --name <contributor> [--entropy <hex-or-env>]
 *   finalize   --dir <dir> --beacon-hex <hex32> [--beacon-iter <n>] [--out-artifacts-dir <dir>]
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as snarkjs from 'snarkjs';

export const DEFAULT_CIRCUIT_NAME = 'shield_joinsplit_v2_bn254';
export const GENESIS_TRANSCRIPT_HASH = '0'.repeat(64);
export const TRANSCRIPT_FILENAME = 'ceremony_transcript.json';
export const MANIFEST_FILENAME = 'ceremony_manifest.json';
export const FINAL_ZKEY_FILENAME = 'shield_joinsplit_v2_final.zkey';
export const VK_JSON_FILENAME = 'verification_key.json';
export const GNARK_VK_BIN_FILENAME = 'shield_joinsplit_v2.vk.bin';

/** BN254 base field prime p (matches src/shield/groth16.ts & gnark-crypto/ecc/bn254). */
const BN254_FP_MODULUS =
  21888242871839275222246405745257275088696311157297823662689037894645226208583n;
const DECIMAL_RE = /^(0|[1-9][0-9]*)$/;
const HEX_EVEN_RE = /^(?:0x)?([0-9a-fA-F]{2})+$/;

export function sha256Bytes(bytes) {
  return crypto.createHash('sha256').update(bytes).digest();
}

export function sha256Hex(bytes) {
  return crypto.createHash('sha256').update(bytes).digest('hex');
}

export function sha256FileHex(filePath) {
  const hash = crypto.createHash('sha256');
  const buf = fs.readFileSync(filePath);
  hash.update(buf);
  return hash.digest('hex');
}

export function canonicalJsonString(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalJsonString(v)).join(',')}]`;
  }
  const keys = Object.keys(value)
    .filter((k) => value[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJsonString(value[k])}`).join(',')}}`;
}

export function computeTranscriptEntryHash(entryWithoutHash) {
  const { entryHash: _ignored, ...core } = entryWithoutHash;
  void _ignored;
  return sha256Hex(Buffer.from(canonicalJsonString(core), 'utf8'));
}

export function validateTranscriptChain(transcript) {
  if (
    !transcript ||
    transcript.schema !== 'trueopen.shield.ceremony_transcript.v1' ||
    !Array.isArray(transcript.entries) ||
    transcript.entries.length === 0
  ) {
    throw new Error('Invalid or empty ceremony_transcript.json');
  }

  let expectedPrev = GENESIS_TRANSCRIPT_HASH;
  let prevZkeySha = null;

  for (let i = 0; i < transcript.entries.length; i++) {
    const entry = transcript.entries[i];
    if (entry.index !== i) {
      throw new Error(`Transcript entry index mismatch at #${i}: got ${entry.index}`);
    }
    if (entry.prevTranscriptHash !== expectedPrev) {
      throw new Error(
        `Transcript hash chain broken at entry #${i}: prevTranscriptHash=${entry.prevTranscriptHash}, expected=${expectedPrev}`,
      );
    }
    const recomputed = computeTranscriptEntryHash(entry);
    if (entry.entryHash !== recomputed) {
      throw new Error(
        `Transcript entry #${i} hash mismatch: recorded=${entry.entryHash}, recomputed=${recomputed}`,
      );
    }
    if (i === 0) {
      if (entry.kind !== 'init') {
        throw new Error(`Transcript entry #0 must be 'init', got ${JSON.stringify(entry.kind)}`);
      }
      if (entry.outputZkeySha256 !== transcript.initialZkeySha256) {
        throw new Error('Transcript entry #0 outputZkeySha256 does not match initialZkeySha256');
      }
    } else {
      if (entry.inputZkeySha256 !== prevZkeySha) {
        throw new Error(
          `Transcript zkey chain broken at entry #${i}: inputZkeySha256=${entry.inputZkeySha256} != prev outputZkeySha256=${prevZkeySha}`,
        );
      }
    }
    prevZkeySha = entry.outputZkeySha256;
    expectedPrev = entry.entryHash;
  }

  if (transcript.headTranscriptHash !== expectedPrev) {
    throw new Error(
      `Transcript headTranscriptHash (${transcript.headTranscriptHash}) != last entryHash (${expectedPrev})`,
    );
  }
}

function parseFp(label, raw) {
  if (typeof raw !== 'string' || !DECIMAL_RE.test(raw)) {
    throw new Error(`gnark vk export: ${label} must be canonical unsigned decimal`);
  }
  const v = BigInt(raw);
  if (v >= BN254_FP_MODULUS) {
    throw new Error(`gnark vk export: ${label} exceeds BN254 Fp modulus`);
  }
  return v;
}

function fpToBytes32BE(v) {
  const out = new Uint8Array(32);
  let cur = v;
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(cur & 0xffn);
    cur >>= 8n;
  }
  return out;
}

function encodeUncompressedG1(label, pt) {
  if (!Array.isArray(pt) || pt.length < 2) {
    throw new Error(`gnark vk export: ${label} must have at least 2 coordinates`);
  }
  if (pt.length >= 3 && pt[2] !== '1') {
    throw new Error(`gnark vk export: ${label} projective Z must be "1"`);
  }
  const x = parseFp(`${label}.x`, pt[0]);
  const y = parseFp(`${label}.y`, pt[1]);
  if (x === 0n && y === 0n) {
    throw new Error(`gnark vk export: ${label} must not be point at infinity`);
  }
  const out = new Uint8Array(64);
  out.set(fpToBytes32BE(x), 0);
  out.set(fpToBytes32BE(y), 32);
  return out;
}

function encodeUncompressedG2(label, pt) {
  if (!Array.isArray(pt) || pt.length < 2) {
    throw new Error(`gnark vk export: ${label} must have at least 2 Fp2 coordinates`);
  }
  const xPair = pt[0];
  const yPair = pt[1];
  if (!Array.isArray(xPair) || xPair.length !== 2 || !Array.isArray(yPair) || yPair.length !== 2) {
    throw new Error(`gnark vk export: ${label} Fp2 coordinates must each have 2 elements`);
  }
  if (pt.length >= 3) {
    const zPair = pt[2];
    if (!Array.isArray(zPair) || zPair.length !== 2 || zPair[0] !== '1' || zPair[1] !== '0') {
      throw new Error(`gnark vk export: ${label} projective Z must be ["1","0"]`);
    }
  }
  const xA0 = parseFp(`${label}.x.c0`, xPair[0]);
  const xA1 = parseFp(`${label}.x.c1`, xPair[1]);
  const yA0 = parseFp(`${label}.y.c0`, yPair[0]);
  const yA1 = parseFp(`${label}.y.c1`, yPair[1]);
  if (xA0 === 0n && xA1 === 0n && yA0 === 0n && yA1 === 0n) {
    throw new Error(`gnark vk export: ${label} must not be point at infinity`);
  }
  // gnark-crypto BN254 G2 RawBytes order: X.A1 || X.A0 || Y.A1 || Y.A0.
  const out = new Uint8Array(128);
  out.set(fpToBytes32BE(xA1), 0);
  out.set(fpToBytes32BE(xA0), 32);
  out.set(fpToBytes32BE(yA1), 64);
  out.set(fpToBytes32BE(yA0), 96);
  return out;
}

/**
 * Encodes a snarkjs BN254 Groth16 verifying key JSON into the exact canonical gnark-crypto binary
 * format (`Alpha (64B) || Beta (128B) || Gamma (128B) || Delta (128B) || u32_be(len(IC)) || IC[0..n-1]`)
 * parsed byte-for-byte by `node` (`x/shield` `UnmarshalVK`) and `nexus` (`gnark` `ReadFrom`).
 */
export function encodeSnarkjsVkToGnarkBytes(vk) {
  if (vk.protocol && vk.protocol !== 'groth16') {
    throw new Error(`gnark vk export: unsupported protocol ${JSON.stringify(vk.protocol)}`);
  }
  if (vk.curve && vk.curve !== 'bn128') {
    throw new Error(`gnark vk export: unsupported curve ${JSON.stringify(vk.curve)}`);
  }
  if (!Array.isArray(vk.IC) || vk.IC.length === 0) {
    throw new Error('gnark vk export: VK IC must be non-empty');
  }
  if (vk.nPublic !== undefined && vk.IC.length !== vk.nPublic + 1) {
    throw new Error(`gnark vk export: VK IC length ${vk.IC.length} != nPublic + 1 (${vk.nPublic + 1})`);
  }

  const alpha = encodeUncompressedG1('vk_alpha_1', vk.vk_alpha_1);
  const beta = encodeUncompressedG2('vk_beta_2', vk.vk_beta_2);
  const gamma = encodeUncompressedG2('vk_gamma_2', vk.vk_gamma_2);
  const delta = encodeUncompressedG2('vk_delta_2', vk.vk_delta_2);
  const icBytes = vk.IC.map((pt, i) => encodeUncompressedG1(`IC[${i}]`, pt));

  const total = 64 + 128 * 3 + 4 + icBytes.length * 64;
  const out = new Uint8Array(total);
  let offset = 0;
  out.set(alpha, offset);
  offset += 64;
  out.set(beta, offset);
  offset += 128;
  out.set(gamma, offset);
  offset += 128;
  out.set(delta, offset);
  offset += 128;
  new DataView(out.buffer, out.byteOffset, out.byteLength).setUint32(offset, icBytes.length, false);
  offset += 4;
  for (const pt of icBytes) {
    out.set(pt, offset);
    offset += 64;
  }

  return {
    verifyingKey: out,
    verifyingKeyHash: sha256Bytes(out),
    publicInputCount: icBytes.length - 1,
  };
}

export async function terminateCurvePool() {
  if (globalThis.curve_bn128 && typeof globalThis.curve_bn128.terminate === 'function') {
    await globalThis.curve_bn128.terminate();
    globalThis.curve_bn128 = null;
  }
}

function resolveUserEntropyBuffer(entropyOpt) {
  let raw = entropyOpt;
  if ((raw === undefined || raw === '') && process.env.TRUEOPEN_CEREMONY_ENTROPY) {
    raw = process.env.TRUEOPEN_CEREMONY_ENTROPY;
  }
  if (raw === undefined || raw === '') {
    return Buffer.alloc(0);
  }
  if (raw.startsWith('env:')) {
    const envName = raw.slice(4).trim();
    const val = process.env[envName];
    if (!val) {
      throw new Error(`Environment variable ${JSON.stringify(envName)} for --entropy is unset or empty`);
    }
    raw = val;
  } else if (/^[A-Z][A-Z0-9_]{2,}$/.test(raw) && process.env[raw]) {
    raw = process.env[raw];
  }
  if (HEX_EVEN_RE.test(raw)) {
    const hexClean = raw.startsWith('0x') ? raw.slice(2) : raw;
    return Buffer.from(hexClean, 'hex');
  }
  return Buffer.from(raw, 'utf8');
}

function normalizeBeaconIterationsExp(beaconIter) {
  if (beaconIter === undefined || beaconIter === null || beaconIter === '') {
    return 10; // default 2^10 = 1024 iterations
  }
  const n = Number(beaconIter);
  if (!Number.isSafeInteger(n) || n < 10) {
    throw new Error(`--beacon-iter must be an exponent in [10, 32] or a power-of-two >= 1024, got ${beaconIter}`);
  }
  if (n <= 32) {
    return n;
  }
  const exp = Math.log2(n);
  if (!Number.isInteger(exp) || exp < 10 || exp > 32) {
    throw new Error(`--beacon-iter ${beaconIter} must be either an exponent in [10, 32] or a power of 2 in [1024, 2^32]`);
  }
  return exp;
}

function normalizeBeaconHex32(beaconHex) {
  if (typeof beaconHex !== 'string' || beaconHex.trim() === '') {
    throw new Error('--beacon-hex <hex32> is required');
  }
  const cleaned = beaconHex.trim().replace(/^0x/i, '').toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(cleaned)) {
    throw new Error(`--beacon-hex must be a 32-byte (64-hex-char) public randomness value, got ${JSON.stringify(beaconHex)}`);
  }
  if (/^0+$/.test(cleaned)) {
    throw new Error('--beacon-hex must not be all zeros');
  }
  return cleaned;
}

export async function ceremonyInit({ r1csPath, ptauPath, outDir, circuitName = DEFAULT_CIRCUIT_NAME }) {
  if (!r1csPath || !fs.existsSync(r1csPath)) {
    throw new Error(`--r1cs file does not exist: ${r1csPath}`);
  }
  if (!ptauPath || !fs.existsSync(ptauPath)) {
    throw new Error(`--ptau file does not exist: ${ptauPath}`);
  }
  if (!outDir) {
    throw new Error('--out-dir <dir> is required');
  }

  const resolvedR1cs = path.resolve(r1csPath);
  const resolvedPtau = path.resolve(ptauPath);
  const resolvedOutDir = path.resolve(outDir);
  fs.mkdirSync(resolvedOutDir, { recursive: true });

  const transcriptPath = path.join(resolvedOutDir, TRANSCRIPT_FILENAME);
  if (fs.existsSync(transcriptPath)) {
    throw new Error(`Ceremony transcript already exists at ${transcriptPath}; use an empty --out-dir`);
  }

  const zkey0Path = path.join(resolvedOutDir, '0000.zkey');
  const r1csInfo = await snarkjs.r1cs.info(resolvedR1cs);
  await snarkjs.zKey.newZKey(resolvedR1cs, resolvedPtau, zkey0Path);

  const r1csSha256 = sha256FileHex(resolvedR1cs);
  const ptauSha256 = sha256FileHex(resolvedPtau);
  const zkey0Sha256 = sha256FileHex(zkey0Path);
  const publicInputCount = (r1csInfo.nPubInputs ?? 0) + (r1csInfo.nOutputs ?? 0);
  const timestamp = new Date().toISOString();

  const initEntryCore = {
    index: 0,
    kind: 'init',
    prevTranscriptHash: GENESIS_TRANSCRIPT_HASH,
    circuitName,
    constraintCount: r1csInfo.nConstraints,
    publicInputCount,
    r1csSha256,
    ptauSha256,
    outputZkeyFile: '0000.zkey',
    outputZkeySha256: zkey0Sha256,
    timestamp,
  };
  const initEntry = {
    ...initEntryCore,
    entryHash: computeTranscriptEntryHash(initEntryCore),
  };

  const transcript = {
    schema: 'trueopen.shield.ceremony_transcript.v1',
    circuitName,
    constraintCount: r1csInfo.nConstraints,
    publicInputCount,
    wireCount: r1csInfo.nVars,
    r1csFile: path.basename(resolvedR1cs),
    r1csPath: resolvedR1cs,
    r1csSha256,
    ptauFile: path.basename(resolvedPtau),
    ptauPath: resolvedPtau,
    ptauSha256,
    initialZkeyFile: '0000.zkey',
    initialZkeySha256: zkey0Sha256,
    finalized: false,
    headTranscriptHash: initEntry.entryHash,
    entries: [initEntry],
  };

  fs.writeFileSync(transcriptPath, JSON.stringify(transcript, null, 2) + '\n');
  return { transcriptPath, zkey0Path, transcript };
}

export async function ceremonyContribute({ dir, name, entropy }) {
  if (!dir) throw new Error('--dir <dir> is required');
  if (!name || typeof name !== 'string' || name.trim() === '') {
    throw new Error('--name <contributor> is required');
  }

  const resolvedDir = path.resolve(dir);
  const transcriptPath = path.join(resolvedDir, TRANSCRIPT_FILENAME);
  if (!fs.existsSync(transcriptPath)) {
    throw new Error(`Missing ${TRANSCRIPT_FILENAME} in ${resolvedDir}; run 'init' first`);
  }

  const transcript = JSON.parse(fs.readFileSync(transcriptPath, 'utf8'));
  validateTranscriptChain(transcript);
  if (transcript.finalized) {
    throw new Error('Ceremony is already finalized; no further contributions may be added');
  }

  const lastEntry = transcript.entries[transcript.entries.length - 1];
  const prevZkeyPath = path.join(resolvedDir, lastEntry.outputZkeyFile);
  if (!fs.existsSync(prevZkeyPath)) {
    throw new Error(`Previous zkey file missing: ${prevZkeyPath}`);
  }
  const actualPrevSha = sha256FileHex(prevZkeyPath);
  if (actualPrevSha !== lastEntry.outputZkeySha256) {
    throw new Error(
      `Input zkey ${lastEntry.outputZkeyFile} SHA-256 mismatch: on-disk=${actualPrevSha}, transcript=${lastEntry.outputZkeySha256}`,
    );
  }

  const contributionIndex = transcript.entries.filter((e) => e.kind === 'contribute').length + 1;
  const nextZkeyFile = `${String(contributionIndex).padStart(4, '0')}.zkey`;
  const nextZkeyPath = path.join(resolvedDir, nextZkeyFile);

  const csprngBytes = crypto.randomBytes(64);
  const userEntropyBuf = resolveUserEntropyBuffer(entropy);
  const mixedDigest = crypto
    .createHash('sha512')
    .update('TRUEOPEN_GROTH16_PHASE2_ENTROPY_V1')
    .update(csprngBytes)
    .update(Buffer.from([userEntropyBuf.length > 0 ? 1 : 0]))
    .update(userEntropyBuf)
    .digest();

  let contributionHashBytes;
  try {
    // Pass mixed 512-bit CSPRNG+user entropy hex to snarkjs, then wipe buffers immediately.
    const mixedHex = mixedDigest.toString('hex');
    contributionHashBytes = await snarkjs.zKey.contribute(
      prevZkeyPath,
      nextZkeyPath,
      name.trim(),
      mixedHex,
    );
  } finally {
    csprngBytes.fill(0);
    userEntropyBuf.fill(0);
    mixedDigest.fill(0);
  }

  const contributionHash = Buffer.from(contributionHashBytes).toString('hex');
  const outputZkeySha256 = sha256FileHex(nextZkeyPath);
  const timestamp = new Date().toISOString();

  const entryCore = {
    index: transcript.entries.length,
    kind: 'contribute',
    prevTranscriptHash: transcript.headTranscriptHash,
    contributorName: name.trim(),
    contributionIndex,
    inputZkeyFile: lastEntry.outputZkeyFile,
    inputZkeySha256: actualPrevSha,
    outputZkeyFile: nextZkeyFile,
    outputZkeySha256,
    contributionHash,
    timestamp,
  };
  const entry = {
    ...entryCore,
    entryHash: computeTranscriptEntryHash(entryCore),
  };

  transcript.entries.push(entry);
  transcript.headTranscriptHash = entry.entryHash;
  fs.writeFileSync(transcriptPath, JSON.stringify(transcript, null, 2) + '\n');

  return {
    transcriptPath,
    nextZkeyPath,
    contributionIndex,
    contributionHash,
    outputZkeySha256,
    entryHash: entry.entryHash,
  };
}

export async function ceremonyFinalize({
  dir,
  beaconHex,
  beaconIter = 10,
  outArtifactsDir,
}) {
  if (!dir) throw new Error('--dir <dir> is required');
  const resolvedDir = path.resolve(dir);
  const resolvedArtifactsDir = outArtifactsDir ? path.resolve(outArtifactsDir) : resolvedDir;
  fs.mkdirSync(resolvedArtifactsDir, { recursive: true });

  const transcriptPath = path.join(resolvedDir, TRANSCRIPT_FILENAME);
  if (!fs.existsSync(transcriptPath)) {
    throw new Error(`Missing ${TRANSCRIPT_FILENAME} in ${resolvedDir}`);
  }
  const transcript = JSON.parse(fs.readFileSync(transcriptPath, 'utf8'));
  validateTranscriptChain(transcript);
  if (transcript.finalized) {
    throw new Error('Ceremony is already finalized');
  }

  const contribEntries = transcript.entries.filter((e) => e.kind === 'contribute');
  if (contribEntries.length < 1) {
    throw new Error('At least 1 Phase-2 contribution is required before finalizing the ceremony');
  }

  const cleanBeaconHex = normalizeBeaconHex32(beaconHex);
  const numIterationsExp = normalizeBeaconIterationsExp(beaconIter);
  const iterations = 2 ** numIterationsExp;

  const lastEntry = transcript.entries[transcript.entries.length - 1];
  const prevZkeyPath = path.join(resolvedDir, lastEntry.outputZkeyFile);
  if (!fs.existsSync(prevZkeyPath)) {
    throw new Error(`Latest contribution zkey missing: ${prevZkeyPath}`);
  }
  const actualPrevSha = sha256FileHex(prevZkeyPath);
  if (actualPrevSha !== lastEntry.outputZkeySha256) {
    throw new Error(
      `Latest zkey ${lastEntry.outputZkeyFile} SHA-256 mismatch: on-disk=${actualPrevSha}, transcript=${lastEntry.outputZkeySha256}`,
    );
  }

  const finalZkeyPath = path.join(resolvedArtifactsDir, FINAL_ZKEY_FILENAME);
  const vkJsonPath = path.join(resolvedArtifactsDir, VK_JSON_FILENAME);
  const vkBinPath = path.join(resolvedArtifactsDir, GNARK_VK_BIN_FILENAME);

  const beaconHashResult = await snarkjs.zKey.beacon(
    prevZkeyPath,
    finalZkeyPath,
    'Final Public Randomness Beacon',
    cleanBeaconHex,
    numIterationsExp,
  );
  if (beaconHashResult === false) {
    throw new Error('snarkjs.zKey.beacon failed');
  }
  const beaconContributionHash = Buffer.from(beaconHashResult).toString('hex');

  const vkJson = await snarkjs.zKey.exportVerificationKey(finalZkeyPath);
  const vkJsonContent = JSON.stringify(vkJson, null, 2) + '\n';
  fs.writeFileSync(vkJsonPath, vkJsonContent);

  const encodedGnark = encodeSnarkjsVkToGnarkBytes(vkJson);
  fs.writeFileSync(vkBinPath, encodedGnark.verifyingKey);

  const finalZkeySha256 = sha256FileHex(finalZkeyPath);
  const vkJsonSha256 = sha256FileHex(vkJsonPath);
  const gnarkVkBinSha256 = Buffer.from(encodedGnark.verifyingKeyHash).toString('hex');
  const finalizedAt = new Date().toISOString();

  const finalizeEntryCore = {
    index: transcript.entries.length,
    kind: 'finalize',
    prevTranscriptHash: transcript.headTranscriptHash,
    beaconHex: cleanBeaconHex,
    beaconIterationsExp: numIterationsExp,
    beaconIterations: iterations,
    beaconContributionHash,
    inputZkeyFile: lastEntry.outputZkeyFile,
    inputZkeySha256: actualPrevSha,
    outputZkeyFile: FINAL_ZKEY_FILENAME,
    outputZkeySha256: finalZkeySha256,
    verificationKeyJsonFile: VK_JSON_FILENAME,
    verificationKeyJsonSha256: vkJsonSha256,
    gnarkVkBinFile: GNARK_VK_BIN_FILENAME,
    gnarkVkBinSha256,
    timestamp: finalizedAt,
  };
  const finalizeEntry = {
    ...finalizeEntryCore,
    entryHash: computeTranscriptEntryHash(finalizeEntryCore),
  };

  transcript.entries.push(finalizeEntry);
  transcript.headTranscriptHash = finalizeEntry.entryHash;
  transcript.finalized = true;
  transcript.artifactsDir = resolvedArtifactsDir;
  fs.writeFileSync(transcriptPath, JSON.stringify(transcript, null, 2) + '\n');

  const transcriptSha256 = sha256FileHex(transcriptPath);
  const manifest = {
    schema: 'trueopen.shield.ceremony_manifest.v1',
    circuitName: transcript.circuitName,
    isDevArtifact: false,
    constraintCount: transcript.constraintCount,
    publicInputCount: encodedGnark.publicInputCount,
    contributorCount: contribEntries.length,
    contributors: contribEntries.map((c) => ({
      contributionIndex: c.contributionIndex,
      name: c.contributorName,
      outputZkeyFile: c.outputZkeyFile,
      outputZkeySha256: c.outputZkeySha256,
      contributionHash: c.contributionHash,
      timestamp: c.timestamp,
    })),
    beacon: {
      beaconHex: cleanBeaconHex,
      numIterationsExp,
      iterations,
      contributionHash: beaconContributionHash,
    },
    artifacts: {
      r1csSha256: transcript.r1csSha256,
      ptauSha256: transcript.ptauSha256,
      initialZkeySha256: transcript.initialZkeySha256,
      finalZkeyFile: FINAL_ZKEY_FILENAME,
      finalZkeySha256,
      verificationKeyJsonFile: VK_JSON_FILENAME,
      verificationKeyJsonSha256: vkJsonSha256,
      gnarkVkBinFile: GNARK_VK_BIN_FILENAME,
      gnarkVkBinSha256,
      gnarkVkByteLength: encodedGnark.verifyingKey.length,
    },
    headTranscriptHash: transcript.headTranscriptHash,
    transcriptSha256,
    finalizedAt,
  };

  const manifestJson = JSON.stringify(manifest, null, 2) + '\n';
  const manifestPath = path.join(resolvedArtifactsDir, MANIFEST_FILENAME);
  fs.writeFileSync(manifestPath, manifestJson);
  if (resolvedArtifactsDir !== resolvedDir) {
    fs.writeFileSync(path.join(resolvedDir, MANIFEST_FILENAME), manifestJson);
  }

  return {
    transcriptPath,
    manifestPath,
    finalZkeyPath,
    vkJsonPath,
    vkBinPath,
    manifest,
  };
}

function parseCliFlags(args) {
  const flags = {};
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg.startsWith('--')) {
      const key = arg.slice(2);
      const next = args[i + 1];
      if (next !== undefined && !next.startsWith('--')) {
        flags[key] = next;
        i++;
      } else {
        flags[key] = true;
      }
    }
  }
  return flags;
}

function printUsage() {
  console.error(
    [
      'Usage:',
      '  node ceremony_phase2.mjs init --r1cs <path> --ptau <path> --out-dir <dir> [--circuit-name <name>]',
      '  node ceremony_phase2.mjs contribute --dir <dir> --name <contributor> [--entropy <hex-or-env>]',
      '  node ceremony_phase2.mjs finalize --dir <dir> --beacon-hex <hex32> [--beacon-iter <n>] [--out-artifacts-dir <dir>]',
    ].join('\n'),
  );
}

async function runCli() {
  const [, , subcommand, ...rest] = process.argv;
  if (!subcommand || subcommand === '--help' || subcommand === '-h') {
    printUsage();
    process.exit(subcommand ? 0 : 1);
  }
  const flags = parseCliFlags(rest);
  try {
    if (subcommand === 'init') {
      const res = await ceremonyInit({
        r1csPath: flags.r1cs,
        ptauPath: flags.ptau,
        outDir: flags['out-dir'],
        ...(typeof flags['circuit-name'] === 'string' ? { circuitName: flags['circuit-name'] } : {}),
      });
      console.log(
        `[ceremony:init] circuit=${res.transcript.circuitName} constraints=${res.transcript.constraintCount} zkey0_sha256=${res.transcript.initialZkeySha256}`,
      );
    } else if (subcommand === 'contribute') {
      const res = await ceremonyContribute({
        dir: flags.dir,
        name: flags.name,
        entropy: typeof flags.entropy === 'string' ? flags.entropy : undefined,
      });
      console.log(
        `[ceremony:contribute] #${res.contributionIndex} zkey=${path.basename(res.nextZkeyPath)} sha256=${res.outputZkeySha256} contribution_hash=${res.contributionHash}`,
      );
    } else if (subcommand === 'finalize') {
      const res = await ceremonyFinalize({
        dir: flags.dir,
        beaconHex: flags['beacon-hex'],
        beaconIter: flags['beacon-iter'],
        outArtifactsDir: typeof flags['out-artifacts-dir'] === 'string' ? flags['out-artifacts-dir'] : undefined,
      });
      console.log(
        `[ceremony:finalize] contributors=${res.manifest.contributorCount} final_zkey_sha256=${res.manifest.artifacts.finalZkeySha256} gnark_vk_sha256=${res.manifest.artifacts.gnarkVkBinSha256}`,
      );
    } else {
      printUsage();
      process.exit(1);
    }
  } finally {
    await terminateCurvePool();
  }
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  runCli().catch((err) => {
    console.error(`[ceremony_phase2] ERROR: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  });
}
