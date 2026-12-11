#!/usr/bin/env node
/**
 * Production Multi-Party Phase-2 Groth16 Trusted Setup Ceremony CLI for `ShieldJoinSplitV2`
 * (`shield_joinsplit_v2_bn254`, BN254).
 *
 * Subcommands:
 *   init       --r1cs <path> --ptau <path> --out-dir <dir> [--circuit-name <name>] [--allow-untrusted-dev-ptau]
 *   contribute --dir <dir> --name <contributor> --signing-key <hex32-or-env:CEREMONY_*> [--sig-alg ed25519|secp256k1] [--participant-id <id>] [--entropy <env:CEREMONY_*|hex>|--entropy-file <path>]
 *   finalize   --dir <dir> --beacon-source <drand|bitcoin-block> [--beacon-round <n> --beacon-signature <hex> | --beacon-height <n> --beacon-hex <hex32>] [--min-contributions <n>] [--beacon-iter <n>] [--out-artifacts-dir <dir>]
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as snarkjs from 'snarkjs';

export const DEFAULT_CIRCUIT_NAME = 'shield_joinsplit_v2_bn254';
export const DEFAULT_MIN_CEREMONY_CONTRIBUTIONS = 2;
export const GENESIS_TRANSCRIPT_HASH = '0'.repeat(64);
export const TRANSCRIPT_FILENAME = 'ceremony_transcript.json';
export const MANIFEST_FILENAME = 'ceremony_manifest.json';
export const FINAL_ZKEY_FILENAME = 'shield_joinsplit_v2_final.zkey';
export const VK_JSON_FILENAME = 'verification_key.json';
export const GNARK_VK_BIN_FILENAME = 'shield_joinsplit_v2.vk.bin';

/**
 * Explicit allowlist of trusted public Phase-1 Perpetual Powers-of-Tau (`.ptau`) SHA-256 digests.
 * Arbitrary unknown `.ptau` files are strictly refused unless `--allow-untrusted-dev-ptau` is passed,
 * which permanently taints the transcript and forces `production_ready: false` in the output manifest.
 */
export const TRUSTED_PHASE1_PTAU_ALLOWLIST = new Map([
  [
    'ed3622a7c79b0b49aadd134ebbc5b77df8c8c59bccebdfd0d9bf2c1a51561cf9',
    'ppot_0080_16.ptau (PSE Perpetual Powers of Tau pot28_0080, 2^16)',
  ],
]);

/** BN254 base field prime p (matches src/shield/groth16.ts & gnark-crypto/ecc/bn254). */
const BN254_FP_MODULUS =
  21888242871839275222246405745257275088696311157297823662689037894645226208583n;
const DECIMAL_RE = /^(0|[1-9][0-9]*)$/;
const HEX_EVEN_RE = /^(?:0x)?([0-9a-fA-F]{2})+$/;
const HEX64_CLEAN_RE = /^[0-9a-f]{64}$/;
const SAFE_IDENTIFIER_RE = /^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$/;
const SAFE_CEREMONY_ENV_RE = /^(?:TRUEOPEN_CEREMONY|CEREMONY)_[A-Z0-9_]{1,64}$/;

// DER wrappers for raw 32-byte Ed25519 and secp256k1 keys via Node built-in `node:crypto`
const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const SECP256K1_SEC1_HEAD = Buffer.from('30740201010420', 'hex');
const SECP256K1_SEC1_MID = Buffer.from('a00706052b8104000aa144034200', 'hex');
const SECP256K1_SPKI_COMPRESSED_PREFIX = Buffer.from(
  '3036301006072a8648ce3d020106052b8104000a032200',
  'hex',
);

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

export function sanitizeCeremonyIdentifier(label, raw) {
  if (typeof raw !== 'string') {
    throw new Error(`${label} must be a non-empty string`);
  }
  const trimmed = raw.trim();
  if (!SAFE_IDENTIFIER_RE.test(trimmed)) {
    throw new Error(
      `${label} contains invalid or unsafe characters (allowed: [A-Za-z0-9._:@/-], 1..128 chars)`,
    );
  }
  return trimmed;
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

export function buildContributionSignPayload({
  contributionIndex,
  prevZkeySha256,
  newZkeySha256,
  participantId,
}) {
  if (!Number.isSafeInteger(contributionIndex) || contributionIndex < 1) {
    throw new Error(`Invalid contribution_index ${contributionIndex}`);
  }
  if (!HEX64_CLEAN_RE.test(prevZkeySha256) || !HEX64_CLEAN_RE.test(newZkeySha256)) {
    throw new Error('prev_zkey_sha256 and new_zkey_sha256 must be 64-char lowercase hex');
  }
  const cleanId = sanitizeCeremonyIdentifier('participant_id', participantId);
  return canonicalJsonString({
    contribution_index: contributionIndex,
    new_zkey_sha256: newZkeySha256,
    participant_id: cleanId,
    prev_zkey_sha256: prevZkeySha256,
  });
}

function resolveSecretValueBuffer(label, optValue, fileOptPath, defaultEnvVar) {
  if (fileOptPath !== undefined && fileOptPath !== '') {
    const resolvedFile = path.resolve(String(fileOptPath));
    if (!fs.existsSync(resolvedFile)) {
      throw new Error(`${label} file does not exist: ${resolvedFile}`);
    }
    const rawFromFile = fs.readFileSync(resolvedFile, 'utf8').trim();
    if (rawFromFile === '') {
      throw new Error(`${label} file is empty: ${resolvedFile}`);
    }
    return decodeHexOrUtf8Buffer(rawFromFile);
  }

  let raw = optValue;
  if ((raw === undefined || raw === '') && defaultEnvVar && process.env[defaultEnvVar]) {
    raw = `env:${defaultEnvVar}`;
  }
  if (raw === undefined || raw === '') {
    return Buffer.alloc(0);
  }
  if (typeof raw !== 'string') {
    throw new Error(`${label} must be a string`);
  }
  if (raw.startsWith('env:')) {
    const envName = raw.slice(4).trim();
    if (!SAFE_CEREMONY_ENV_RE.test(envName)) {
      throw new Error(
        `Invalid environment variable name ${JSON.stringify(envName)} for ${label}; must match ${SAFE_CEREMONY_ENV_RE}`,
      );
    }
    const val = process.env[envName];
    if (!val || val.trim() === '') {
      throw new Error(`Environment variable ${JSON.stringify(envName)} for ${label} is unset or empty`);
    }
    return decodeHexOrUtf8Buffer(val.trim());
  }
  return decodeHexOrUtf8Buffer(raw);
}

function decodeHexOrUtf8Buffer(raw) {
  if (HEX_EVEN_RE.test(raw)) {
    const hexClean = raw.startsWith('0x') || raw.startsWith('0X') ? raw.slice(2) : raw;
    return Buffer.from(hexClean, 'hex');
  }
  return Buffer.from(raw, 'utf8');
}

export function signContributionAttestation({
  signatureScheme = 'ed25519',
  signingKeyBytes,
  contributionIndex,
  prevZkeySha256,
  newZkeySha256,
  participantId,
}) {
  if (!(signingKeyBytes instanceof Uint8Array) || signingKeyBytes.length !== 32) {
    throw new Error(
      `Participant signing key for ${signatureScheme} must be a 32-byte private key (64 hex chars), got ${signingKeyBytes?.length ?? 0} bytes`,
    );
  }
  const scheme = String(signatureScheme).toLowerCase();
  if (scheme !== 'ed25519' && scheme !== 'secp256k1') {
    throw new Error(`Unsupported participant signature scheme ${JSON.stringify(signatureScheme)} (expected 'ed25519' or 'secp256k1')`);
  }

  let pubkeyHex;
  let resolvedParticipantId = participantId;
  let privKeyObj;

  if (scheme === 'ed25519') {
    const pkcs8Der = Buffer.concat([ED25519_PKCS8_PREFIX, Buffer.from(signingKeyBytes)]);
    try {
      privKeyObj = crypto.createPrivateKey({ key: pkcs8Der, format: 'der', type: 'pkcs8' });
    } finally {
      pkcs8Der.fill(0);
    }
    const spkiDer = crypto.createPublicKey(privKeyObj).export({ format: 'der', type: 'spki' });
    pubkeyHex = Buffer.from(spkiDer).subarray(ED25519_SPKI_PREFIX.length).toString('hex');
  } else {
    const ecdh = crypto.createECDH('secp256k1');
    ecdh.setPrivateKey(Buffer.from(signingKeyBytes));
    const uncomp65 = ecdh.getPublicKey();
    const comp33 = ecdh.getPublicKey(null, 'compressed');
    pubkeyHex = comp33.toString('hex');
    const sec1Der = Buffer.concat([
      SECP256K1_SEC1_HEAD,
      Buffer.from(signingKeyBytes),
      SECP256K1_SEC1_MID,
      uncomp65,
    ]);
    try {
      privKeyObj = crypto.createPrivateKey({ key: sec1Der, format: 'der', type: 'sec1' });
    } finally {
      sec1Der.fill(0);
    }
  }

  if (!resolvedParticipantId) {
    resolvedParticipantId = `${scheme}:${pubkeyHex}`;
  }
  const cleanParticipantId = sanitizeCeremonyIdentifier('participant_id', resolvedParticipantId);
  const payloadStr = buildContributionSignPayload({
    contributionIndex,
    prevZkeySha256,
    newZkeySha256,
    participantId: cleanParticipantId,
  });
  const msgBuf = Buffer.from(payloadStr, 'utf8');

  let sigBuf;
  if (scheme === 'ed25519') {
    sigBuf = crypto.sign(null, msgBuf, privKeyObj);
  } else {
    sigBuf = crypto.sign('sha256', msgBuf, { key: privKeyObj, dsaEncoding: 'ieee-p1363' });
  }

  return {
    signatureScheme: scheme,
    participantId: cleanParticipantId,
    participantPubkey: pubkeyHex,
    participantSignature: sigBuf.toString('hex'),
  };
}

export function verifyContributionAttestation({
  signatureScheme,
  participantId,
  participantPubkey,
  participantSignature,
  contributionIndex,
  prevZkeySha256,
  newZkeySha256,
}) {
  if (typeof participantPubkey !== 'string' || typeof participantSignature !== 'string') {
    return false;
  }
  const scheme = String(signatureScheme || '').toLowerCase();
  const cleanPub = participantPubkey.trim().replace(/^0x/i, '').toLowerCase();
  const cleanSig = participantSignature.trim().replace(/^0x/i, '').toLowerCase();
  if (!/^[0-9a-f]{128}$/.test(cleanSig)) {
    return false;
  }

  let payloadStr;
  try {
    payloadStr = buildContributionSignPayload({
      contributionIndex,
      prevZkeySha256,
      newZkeySha256,
      participantId,
    });
  } catch {
    return false;
  }
  const msgBuf = Buffer.from(payloadStr, 'utf8');
  const sigBuf = Buffer.from(cleanSig, 'hex');

  try {
    if (scheme === 'ed25519') {
      if (!/^[0-9a-f]{64}$/.test(cleanPub)) return false;
      const spkiDer = Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(cleanPub, 'hex')]);
      const pubKeyObj = crypto.createPublicKey({ key: spkiDer, format: 'der', type: 'spki' });
      return crypto.verify(null, msgBuf, pubKeyObj, sigBuf);
    }
    if (scheme === 'secp256k1') {
      if (!/^0[23][0-9a-f]{64}$/.test(cleanPub)) return false;
      const spkiDer = Buffer.concat([
        SECP256K1_SPKI_COMPRESSED_PREFIX,
        Buffer.from(cleanPub, 'hex'),
      ]);
      const pubKeyObj = crypto.createPublicKey({ key: spkiDer, format: 'der', type: 'spki' });
      return crypto.verify('sha256', msgBuf, { key: pubKeyObj, dsaEncoding: 'ieee-p1363' }, sigBuf);
    }
    return false;
  } catch {
    return false;
  }
}

function hasNonTrivialHexEntropy(hexStr, minUniqueNibbles = 10) {
  const uniqueNibbles = new Set(hexStr.split(''));
  if (uniqueNibbles.size < minUniqueNibbles) {
    return false;
  }
  // Reject simple repeating 8-char or 16-char patterns such as '0123456789abcdef0123456789abcdef...'
  const chunk8 = hexStr.slice(0, 8);
  if (chunk8.repeat(Math.floor(hexStr.length / 8)) === hexStr.slice(0, Math.floor(hexStr.length / 8) * 8)) {
    return false;
  }
  const chunk16 = hexStr.slice(0, 16);
  if (hexStr.length >= 32 && chunk16.repeat(Math.floor(hexStr.length / 16)) === hexStr.slice(0, Math.floor(hexStr.length / 16) * 16)) {
    return false;
  }
  return true;
}

/**
 * Validates an external public randomness beacon transcript (`drand` round + BLS signature where
 * `randomness == SHA-256(signature)`, or `bitcoin-block` height + PoW block hash with >= 8 leading
 * zero hex digits and non-trivial entropy), rejecting operator-invented trivial strings.
 */
export function validatePublicRandomnessBeacon({
  beaconSource,
  beaconHex,
  beaconRound,
  beaconSignature,
  beaconChainHash,
  beaconBlockHeight,
}) {
  const source = typeof beaconSource === 'string' ? beaconSource.trim().toLowerCase() : '';
  if (source !== 'drand' && source !== 'bitcoin-block') {
    throw new Error(
      `External public randomness beacon source is required (--beacon-source drand|bitcoin-block); got ${JSON.stringify(beaconSource)}`,
    );
  }

  if (source === 'drand') {
    const round = Number(beaconRound);
    if (!Number.isSafeInteger(round) || round <= 0) {
      throw new Error(`drand beacon requires a positive integer --beacon-round, got ${JSON.stringify(beaconRound)}`);
    }
    if (typeof beaconSignature !== 'string' || beaconSignature.trim() === '') {
      throw new Error('drand beacon requires --beacon-signature <48B-or-96B-bls-sig-hex>');
    }
    const cleanSig = beaconSignature.trim().replace(/^0x/i, '').toLowerCase();
    if (!/^(?:[0-9a-f]{96}|[0-9a-f]{192})$/.test(cleanSig)) {
      throw new Error(
        `drand --beacon-signature must be 48 bytes (96 hex chars, G1 quicknet) or 96 bytes (192 hex chars, G2 default), got length ${cleanSig.length}`,
      );
    }
    if (!hasNonTrivialHexEntropy(cleanSig, 10)) {
      throw new Error('drand --beacon-signature failed non-trivial entropy check (operator-invented pattern rejected)');
    }
    const derivedRandomness = sha256Hex(Buffer.from(cleanSig, 'hex'));
    if (beaconHex !== undefined && beaconHex !== '') {
      const cleanExplicit = normalizeBeaconHex32(beaconHex);
      if (cleanExplicit !== derivedRandomness) {
        throw new Error(
          `drand randomness mismatch: --beacon-hex (${cleanExplicit}) != SHA-256(signature) (${derivedRandomness})`,
        );
      }
    }
    let cleanChainHash;
    if (beaconChainHash !== undefined && beaconChainHash !== '') {
      cleanChainHash = String(beaconChainHash).trim().replace(/^0x/i, '').toLowerCase();
      if (!HEX64_CLEAN_RE.test(cleanChainHash)) {
        throw new Error('--beacon-chain-hash must be 64 hex chars');
      }
    }
    return {
      source: 'drand',
      beaconHex: derivedRandomness,
      drandRound: round,
      drandSignature: cleanSig,
      ...(cleanChainHash ? { drandChainHash: cleanChainHash } : {}),
    };
  }

  // source === 'bitcoin-block'
  const height = Number(beaconBlockHeight);
  if (!Number.isSafeInteger(height) || height <= 0) {
    throw new Error(
      `bitcoin-block beacon requires a positive integer --beacon-height, got ${JSON.stringify(beaconBlockHeight)}`,
    );
  }
  const cleanBlockHash = normalizeBeaconHex32(beaconHex);
  if (!/^0{8,}[0-9a-f]+$/.test(cleanBlockHash)) {
    throw new Error(
      `bitcoin-block --beacon-hex (${cleanBlockHash}) must be a valid PoW Bitcoin block hash with >= 8 leading zero hex digits`,
    );
  }
  const nonZeroTail = cleanBlockHash.replace(/^0+/, '');
  if (nonZeroTail.length < 16 || !hasNonTrivialHexEntropy(nonZeroTail, 10)) {
    throw new Error(
      'bitcoin-block --beacon-hex failed non-trivial PoW tail entropy check (operator-invented pattern rejected)',
    );
  }
  return {
    source: 'bitcoin-block',
    beaconHex: cleanBlockHash,
    bitcoinBlockHeight: height,
    bitcoinBlockHash: cleanBlockHash,
  };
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

export function validateSignedContributions(contribEntries, minContributions = DEFAULT_MIN_CEREMONY_CONTRIBUTIONS) {
  if (!Number.isSafeInteger(minContributions) || minContributions < 1) {
    throw new Error(`minContributions must be a positive integer, got ${minContributions}`);
  }
  if (contribEntries.length < minContributions) {
    throw new Error(
      `At least ${minContributions} distinct signed Phase-2 contributions are required, got ${contribEntries.length}`,
    );
  }
  const seenParticipantIds = new Set();
  const seenPubkeys = new Set();
  const seenNames = new Set();

  for (let i = 0; i < contribEntries.length; i++) {
    const c = contribEntries[i];
    if (c.contributionIndex !== i + 1) {
      throw new Error(`Contribution #${i + 1} has unexpected contributionIndex=${c.contributionIndex}`);
    }
    if (!c.participantId || !c.participantPubkey || !c.participantSignature || !c.signatureScheme) {
      throw new Error(
        `Contribution #${c.contributionIndex} (${c.contributorName}) is missing required cryptographic signature metadata`,
      );
    }
    const normPub = `${String(c.signatureScheme).toLowerCase()}:${String(c.participantPubkey).toLowerCase()}`;
    if (seenParticipantIds.has(c.participantId)) {
      throw new Error(`Duplicate participant_id ${JSON.stringify(c.participantId)} across ceremony contributions`);
    }
    if (seenPubkeys.has(normPub)) {
      throw new Error(`Duplicate participant public key ${JSON.stringify(normPub)} across ceremony contributions`);
    }
    if (seenNames.has(c.contributorName)) {
      throw new Error(`Duplicate contributorName ${JSON.stringify(c.contributorName)} across ceremony contributions`);
    }
    const sigValid = verifyContributionAttestation({
      signatureScheme: c.signatureScheme,
      participantId: c.participantId,
      participantPubkey: c.participantPubkey,
      participantSignature: c.participantSignature,
      contributionIndex: c.contributionIndex,
      prevZkeySha256: c.inputZkeySha256,
      newZkeySha256: c.outputZkeySha256,
    });
    if (!sigValid) {
      throw new Error(
        `Cryptographic signature verification failed for contribution #${c.contributionIndex} (participant_id=${c.participantId})`,
      );
    }
    seenParticipantIds.add(c.participantId);
    seenPubkeys.add(normPub);
    seenNames.add(c.contributorName);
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
  if (!Array.isArray(xPair) || xPair.length !== 2 || !Array.isArray(yPair) || !Array.isArray(yPair) || yPair.length !== 2) {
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

function resolveUserEntropyBuffer(entropyOpt, entropyFileOpt) {
  const buf = resolveSecretValueBuffer(
    '--entropy',
    entropyOpt,
    entropyFileOpt,
    'TRUEOPEN_CEREMONY_ENTROPY',
  );
  if (buf.length > 0 && buf.length < 16) {
    buf.fill(0);
    throw new Error('User ceremony entropy must be at least 16 bytes (128 bits) when supplied');
  }
  return buf;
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
  if (!HEX64_CLEAN_RE.test(cleaned)) {
    throw new Error(`--beacon-hex must be a 32-byte (64-hex-char) public randomness value, got ${JSON.stringify(beaconHex)}`);
  }
  if (/^0+$/.test(cleaned)) {
    throw new Error('--beacon-hex must not be all zeros');
  }
  return cleaned;
}

export async function ceremonyInit({
  r1csPath,
  ptauPath,
  outDir,
  circuitName = DEFAULT_CIRCUIT_NAME,
  allowUntrustedDevPtau = false,
}) {
  if (!r1csPath || !fs.existsSync(r1csPath)) {
    throw new Error(`--r1cs file does not exist: ${r1csPath}`);
  }
  if (!ptauPath || !fs.existsSync(ptauPath)) {
    throw new Error(`--ptau file does not exist: ${ptauPath}`);
  }
  if (!outDir) {
    throw new Error('--out-dir <dir> is required');
  }
  const cleanCircuitName = sanitizeCeremonyIdentifier('circuitName', circuitName);

  const resolvedR1cs = path.resolve(r1csPath);
  const resolvedPtau = path.resolve(ptauPath);
  const ptauSha256 = sha256FileHex(resolvedPtau);
  const isTrustedPtau = TRUSTED_PHASE1_PTAU_ALLOWLIST.has(ptauSha256);

  if (!isTrustedPtau && allowUntrustedDevPtau !== true) {
    throw new Error(
      `Untrusted Phase-1 Powers-of-Tau (.ptau) SHA-256 ${ptauSha256} is not in TRUSTED_PHASE1_PTAU_ALLOWLIST; ` +
        'pass --allow-untrusted-dev-ptau only for non-production development testing (marks production_ready: false)',
    );
  }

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
  const zkey0Sha256 = sha256FileHex(zkey0Path);
  const publicInputCount = (r1csInfo.nPubInputs ?? 0) + (r1csInfo.nOutputs ?? 0);
  const timestamp = new Date().toISOString();

  const initEntryCore = {
    index: 0,
    kind: 'init',
    prevTranscriptHash: GENESIS_TRANSCRIPT_HASH,
    circuitName: cleanCircuitName,
    constraintCount: r1csInfo.nConstraints,
    publicInputCount,
    r1csSha256,
    ptauSha256,
    ptauTrusted: isTrustedPtau,
    untrustedDevPtau: !isTrustedPtau,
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
    circuitName: cleanCircuitName,
    constraintCount: r1csInfo.nConstraints,
    publicInputCount,
    wireCount: r1csInfo.nVars,
    r1csFile: path.basename(resolvedR1cs),
    r1csPath: resolvedR1cs,
    r1csSha256,
    ptauFile: path.basename(resolvedPtau),
    ptauPath: resolvedPtau,
    ptauSha256,
    ptauTrusted: isTrustedPtau,
    untrustedDevPtau: !isTrustedPtau,
    initialZkeyFile: '0000.zkey',
    initialZkeySha256: zkey0Sha256,
    finalized: false,
    headTranscriptHash: initEntry.entryHash,
    entries: [initEntry],
  };

  fs.writeFileSync(transcriptPath, JSON.stringify(transcript, null, 2) + '\n');
  return { transcriptPath, zkey0Path, transcript };
}

export async function ceremonyContribute({
  dir,
  name,
  entropy,
  entropyFile,
  signingKey,
  signingKeyFile,
  signatureScheme = 'ed25519',
  participantId,
}) {
  if (!dir) throw new Error('--dir <dir> is required');
  const cleanName = sanitizeCeremonyIdentifier('contributor name', name);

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

  const signingKeyBuf = resolveSecretValueBuffer(
    '--signing-key',
    signingKey,
    signingKeyFile,
    'TRUEOPEN_CEREMONY_SIGNING_KEY',
  );
  if (signingKeyBuf.length !== 32) {
    signingKeyBuf.fill(0);
    throw new Error(
      'Each ceremony participant MUST sign their contribution with a 32-byte ed25519/secp256k1 private key (--signing-key <hex32|env:CEREMONY_*> or --signing-key-file <path>)',
    );
  }

  try {
    const existingContribs = transcript.entries.filter((e) => e.kind === 'contribute');
    for (const prev of existingContribs) {
      if (prev.contributorName === cleanName) {
        throw new Error(`Duplicate contributor name ${JSON.stringify(cleanName)} is forbidden`);
      }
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

    const contributionIndex = existingContribs.length + 1;
    const nextZkeyFile = `${String(contributionIndex).padStart(4, '0')}.zkey`;
    const nextZkeyPath = path.join(resolvedDir, nextZkeyFile);

    const csprngBytes = crypto.randomBytes(64);
    const userEntropyBuf = resolveUserEntropyBuffer(entropy, entropyFile);
    const mixedDigest = crypto
      .createHash('sha512')
      .update('TRUEOPEN_GROTH16_PHASE2_ENTROPY_V1')
      .update(csprngBytes)
      .update(Buffer.from([userEntropyBuf.length > 0 ? 1 : 0]))
      .update(userEntropyBuf)
      .digest();

    let contributionHashBytes;
    try {
      const mixedHex = mixedDigest.toString('hex');
      contributionHashBytes = await snarkjs.zKey.contribute(
        prevZkeyPath,
        nextZkeyPath,
        cleanName,
        mixedHex,
      );
    } finally {
      csprngBytes.fill(0);
      userEntropyBuf.fill(0);
      mixedDigest.fill(0);
    }

    const contributionHash = Buffer.from(contributionHashBytes).toString('hex');
    const outputZkeySha256 = sha256FileHex(nextZkeyPath);
    const attestation = signContributionAttestation({
      signatureScheme,
      signingKeyBytes: signingKeyBuf,
      contributionIndex,
      prevZkeySha256: actualPrevSha,
      newZkeySha256: outputZkeySha256,
      participantId,
    });

    for (const prev of existingContribs) {
      if (prev.participantId === attestation.participantId) {
        fs.rmSync(nextZkeyPath, { force: true });
        throw new Error(`Duplicate participant_id ${JSON.stringify(attestation.participantId)} across contributions`);
      }
      if (
        String(prev.signatureScheme).toLowerCase() === attestation.signatureScheme &&
        String(prev.participantPubkey).toLowerCase() === attestation.participantPubkey.toLowerCase()
      ) {
        fs.rmSync(nextZkeyPath, { force: true });
        throw new Error('Duplicate participant signing key across contributions is forbidden');
      }
    }

    const timestamp = new Date().toISOString();
    const entryCore = {
      index: transcript.entries.length,
      kind: 'contribute',
      prevTranscriptHash: transcript.headTranscriptHash,
      contributorName: cleanName,
      participantId: attestation.participantId,
      signatureScheme: attestation.signatureScheme,
      participantPubkey: attestation.participantPubkey,
      participantSignature: attestation.participantSignature,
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
      participantId: attestation.participantId,
      participantPubkey: attestation.participantPubkey,
      participantSignature: attestation.participantSignature,
      entryHash: entry.entryHash,
    };
  } finally {
    signingKeyBuf.fill(0);
  }
}

export async function ceremonyFinalize({
  dir,
  beaconSource,
  beaconHex,
  beaconRound,
  beaconSignature,
  beaconChainHash,
  beaconBlockHeight,
  beaconIter = 10,
  minContributions = DEFAULT_MIN_CEREMONY_CONTRIBUTIONS,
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

  const minContribsNum = Number(minContributions);
  if (!Number.isSafeInteger(minContribsNum) || minContribsNum < 1) {
    throw new Error(`--min-contributions must be a positive integer, got ${minContributions}`);
  }

  const contribEntries = transcript.entries.filter((e) => e.kind === 'contribute');
  validateSignedContributions(contribEntries, minContribsNum);

  const verifiedBeacon = validatePublicRandomnessBeacon({
    beaconSource,
    beaconHex,
    beaconRound,
    beaconSignature,
    beaconChainHash,
    beaconBlockHeight,
  });
  const cleanBeaconHex = verifiedBeacon.beaconHex;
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

  const isTrustedPtau =
    transcript.untrustedDevPtau !== true && TRUSTED_PHASE1_PTAU_ALLOWLIST.has(transcript.ptauSha256);
  const productionReady = isTrustedPtau && contribEntries.length >= DEFAULT_MIN_CEREMONY_CONTRIBUTIONS;

  const finalizeEntryCore = {
    index: transcript.entries.length,
    kind: 'finalize',
    prevTranscriptHash: transcript.headTranscriptHash,
    beaconSource: verifiedBeacon.source,
    beaconHex: cleanBeaconHex,
    ...(verifiedBeacon.drandRound !== undefined ? { drandRound: verifiedBeacon.drandRound } : {}),
    ...(verifiedBeacon.drandSignature !== undefined ? { drandSignature: verifiedBeacon.drandSignature } : {}),
    ...(verifiedBeacon.drandChainHash !== undefined ? { drandChainHash: verifiedBeacon.drandChainHash } : {}),
    ...(verifiedBeacon.bitcoinBlockHeight !== undefined
      ? { bitcoinBlockHeight: verifiedBeacon.bitcoinBlockHeight }
      : {}),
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
    isDevArtifact: !productionReady,
    production_ready: productionReady,
    productionReady,
    ptauTrusted: isTrustedPtau,
    constraintCount: transcript.constraintCount,
    publicInputCount: encodedGnark.publicInputCount,
    contributorCount: contribEntries.length,
    contributors: contribEntries.map((c) => ({
      contributionIndex: c.contributionIndex,
      name: c.contributorName,
      participantId: c.participantId,
      signatureScheme: c.signatureScheme,
      participantPubkey: c.participantPubkey,
      participantSignature: c.participantSignature,
      inputZkeySha256: c.inputZkeySha256,
      outputZkeyFile: c.outputZkeyFile,
      outputZkeySha256: c.outputZkeySha256,
      contributionHash: c.contributionHash,
      timestamp: c.timestamp,
    })),
    beacon: {
      source: verifiedBeacon.source,
      beaconHex: cleanBeaconHex,
      ...(verifiedBeacon.drandRound !== undefined ? { drandRound: verifiedBeacon.drandRound } : {}),
      ...(verifiedBeacon.drandSignature !== undefined ? { drandSignature: verifiedBeacon.drandSignature } : {}),
      ...(verifiedBeacon.drandChainHash !== undefined ? { drandChainHash: verifiedBeacon.drandChainHash } : {}),
      ...(verifiedBeacon.bitcoinBlockHeight !== undefined
        ? { bitcoinBlockHeight: verifiedBeacon.bitcoinBlockHeight }
        : {}),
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
      '  node ceremony_phase2.mjs init --r1cs <path> --ptau <path> --out-dir <dir> [--circuit-name <name>] [--allow-untrusted-dev-ptau]',
      '  node ceremony_phase2.mjs contribute --dir <dir> --name <contributor> --signing-key <hex32|env:CEREMONY_*> [--sig-alg ed25519|secp256k1] [--participant-id <id>] [--entropy <env:CEREMONY_*>|--entropy-file <path>]',
      '  node ceremony_phase2.mjs finalize --dir <dir> --beacon-source <drand|bitcoin-block> [--beacon-round <n> --beacon-signature <hex> | --beacon-height <n> --beacon-hex <hex32>] [--min-contributions <n>] [--beacon-iter <n>] [--out-artifacts-dir <dir>]',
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
        allowUntrustedDevPtau: flags['allow-untrusted-dev-ptau'] === true,
        ...(typeof flags['circuit-name'] === 'string' ? { circuitName: flags['circuit-name'] } : {}),
      });
      console.log(
        `[ceremony:init] circuit=${res.transcript.circuitName} ptau_trusted=${res.transcript.ptauTrusted} constraints=${res.transcript.constraintCount} zkey0_sha256=${res.transcript.initialZkeySha256}`,
      );
    } else if (subcommand === 'contribute') {
      const res = await ceremonyContribute({
        dir: flags.dir,
        name: flags.name,
        entropy: typeof flags.entropy === 'string' ? flags.entropy : undefined,
        entropyFile: typeof flags['entropy-file'] === 'string' ? flags['entropy-file'] : undefined,
        signingKey: typeof flags['signing-key'] === 'string' ? flags['signing-key'] : undefined,
        signingKeyFile: typeof flags['signing-key-file'] === 'string' ? flags['signing-key-file'] : undefined,
        signatureScheme: typeof flags['sig-alg'] === 'string' ? flags['sig-alg'] : 'ed25519',
        participantId: typeof flags['participant-id'] === 'string' ? flags['participant-id'] : undefined,
      });
      console.log(
        `[ceremony:contribute] #${res.contributionIndex} participant=${res.participantId} zkey=${path.basename(res.nextZkeyPath)} sha256=${res.outputZkeySha256} contribution_hash=${res.contributionHash}`,
      );
    } else if (subcommand === 'finalize') {
      const res = await ceremonyFinalize({
        dir: flags.dir,
        beaconSource: flags['beacon-source'],
        beaconHex: typeof flags['beacon-hex'] === 'string' ? flags['beacon-hex'] : undefined,
        beaconRound: flags['beacon-round'],
        beaconSignature: typeof flags['beacon-signature'] === 'string' ? flags['beacon-signature'] : undefined,
        beaconChainHash: typeof flags['beacon-chain-hash'] === 'string' ? flags['beacon-chain-hash'] : undefined,
        beaconBlockHeight: flags['beacon-height'],
        beaconIter: flags['beacon-iter'],
        minContributions: flags['min-contributions'] ?? DEFAULT_MIN_CEREMONY_CONTRIBUTIONS,
        outArtifactsDir: typeof flags['out-artifacts-dir'] === 'string' ? flags['out-artifacts-dir'] : undefined,
      });
      console.log(
        `[ceremony:finalize] production_ready=${res.manifest.production_ready} contributors=${res.manifest.contributorCount} final_zkey_sha256=${res.manifest.artifacts.finalZkeySha256} gnark_vk_sha256=${res.manifest.artifacts.gnarkVkBinSha256}`,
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
