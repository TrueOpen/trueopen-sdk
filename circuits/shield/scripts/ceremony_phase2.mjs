#!/usr/bin/env node
/**
 * Production Multi-Party Phase-2 Groth16 Trusted Setup Ceremony CLI for `ShieldJoinSplitV2`
 * (`shield_joinsplit_v2_bn254`, BN254).
 *
 * Subcommands:
 *   init       --r1cs <path> --ptau <path> --out-dir <dir> --participants-allowlist <path.json> [--circuit-name <name>] [--allow-untrusted-dev-ptau] [--allow-adhoc-participants]
 *   contribute --dir <dir> --name <contributor> --signing-key-file <0600-path> [--sig-alg ed25519|secp256k1] [--participant-id <id>] [--entropy-file <0600-path>] [--signing-key env:CEREMONY_*] [--entropy env:CEREMONY_*]
 *   finalize   --dir <dir> --participants-allowlist <path.json> --beacon-source <drand|bitcoin-block> [--beacon-round <n> --beacon-signature <hex> [--beacon-chain-hash <hex32>] | --beacon-height <n> --beacon-header-hex <80B-hex> [--beacon-hex <hex32>]] [--min-contributions <n>] [--beacon-iter <n>] [--out-artifacts-dir <dir>]
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { bls12_381 } from '@noble/curves/bls12-381';

let _snarkjsPromise;
async function getSnarkjs() {
  if (!_snarkjsPromise) {
    _snarkjsPromise = import('snarkjs');
  }
  return _snarkjsPromise;
}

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

/**
 * Pinned League of Entropy `drand` public networks used for cryptographic BLS12-381 beacon
 * verification and round-timestamp ordering (`round_time = genesisTimeSec + (round - 1) * periodSec`).
 */
export const DRAND_QUICKNET_CHAIN_HASH =
  '52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971';
export const DRAND_DEFAULT_CHAIN_HASH =
  '8990e7a9aaed2ffed73dbd7092123d6f289930540d7651336225dc172e51b2ce';

export const PINNED_DRAND_NETWORKS = new Map([
  [
    DRAND_QUICKNET_CHAIN_HASH,
    {
      name: 'League of Entropy Quicknet (bls-unchained-g1-rfc9380)',
      chainHash: DRAND_QUICKNET_CHAIN_HASH,
      scheme: 'bls-unchained-g1-rfc9380',
      publicKeyHex:
        '83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c8c4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc22b0e17e63aaf4bcb5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a',
      genesisTimeSec: 1692803367,
      periodSec: 3,
      dst: 'BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_',
    },
  ],
  [
    DRAND_DEFAULT_CHAIN_HASH,
    {
      name: 'League of Entropy Default Mainnet (pedersen-bls-chained)',
      chainHash: DRAND_DEFAULT_CHAIN_HASH,
      scheme: 'pedersen-bls-chained',
      publicKeyHex:
        '868f005eb8e6e4ca0a47c8a77ceaa5309a47978a7c71bc5cce96366b5d7a569937c529eeda66c7293784a9402801af31',
      genesisTimeSec: 1595431050,
      periodSec: 30,
      dst: 'BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_',
    },
  ],
]);

/** Bitcoin Difficulty-1 ceiling target (`nBits = 0x1d00ffff` => `0x00000000ffff0000...`, >= 32 bits PoW). */
export const BITCOIN_DIFFICULTY_1_NBITS = 0x1d00ffff;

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

export function deriveParticipantPublicKeyHex(signatureScheme, signingKeyBytes) {
  if (!(signingKeyBytes instanceof Uint8Array) || signingKeyBytes.length !== 32) {
    throw new Error(`signingKeyBytes must be 32 bytes, got ${signingKeyBytes?.length ?? 0}`);
  }
  const scheme = String(signatureScheme).toLowerCase();
  if (scheme === 'ed25519') {
    const pkcs8Der = Buffer.concat([ED25519_PKCS8_PREFIX, Buffer.from(signingKeyBytes)]);
    try {
      const privKeyObj = crypto.createPrivateKey({ key: pkcs8Der, format: 'der', type: 'pkcs8' });
      const spkiDer = crypto.createPublicKey(privKeyObj).export({ format: 'der', type: 'spki' });
      return Buffer.from(spkiDer).subarray(ED25519_SPKI_PREFIX.length).toString('hex');
    } finally {
      pkcs8Der.fill(0);
    }
  }
  if (scheme === 'secp256k1') {
    const ecdh = crypto.createECDH('secp256k1');
    ecdh.setPrivateKey(Buffer.from(signingKeyBytes));
    return ecdh.getPublicKey(null, 'compressed').toString('hex');
  }
  throw new Error(`Unsupported signature scheme ${JSON.stringify(signatureScheme)}`);
}

/**
 * Parses and validates a pre-registered participant public-key allowlist JSON file or array
 * (`[{ participant_id, name, scheme, pubkey_hex }]`, `>= minParticipants` distinct participants).
 */
export function parseParticipantsAllowlist(rawInput, minParticipants = DEFAULT_MIN_CEREMONY_CONTRIBUTIONS) {
  let parsed = rawInput;
  if (typeof rawInput === 'string') {
    const resolvedPath = path.resolve(rawInput);
    if (!fs.existsSync(resolvedPath)) {
      throw new Error(`Participants allowlist file does not exist: ${resolvedPath}`);
    }
    parsed = JSON.parse(fs.readFileSync(resolvedPath, 'utf8'));
  }
  const list = Array.isArray(parsed)
    ? parsed
    : parsed && typeof parsed === 'object' && Array.isArray(parsed.participants)
      ? parsed.participants
      : null;
  if (!Array.isArray(list)) {
    throw new Error('Participants allowlist must be a JSON array (or { "participants": [...] })');
  }
  if (list.length < minParticipants) {
    throw new Error(
      `Participants allowlist must contain at least ${minParticipants} distinct participants, got ${list.length}`,
    );
  }

  const seenIds = new Set();
  const seenNames = new Set();
  const seenPubs = new Set();
  const normalized = [];

  for (let i = 0; i < list.length; i++) {
    const item = list[i];
    if (!item || typeof item !== 'object') {
      throw new Error(`Participants allowlist entry #${i} must be an object`);
    }
    const rawScheme = item.scheme ?? item.signatureScheme;
    const scheme = typeof rawScheme === 'string' ? rawScheme.trim().toLowerCase() : '';
    if (scheme !== 'ed25519' && scheme !== 'secp256k1') {
      throw new Error(
        `Participants allowlist entry #${i} has unsupported scheme ${JSON.stringify(rawScheme)} (expected 'ed25519' or 'secp256k1')`,
      );
    }
    const rawPub = item.pubkey_hex ?? item.participantPubkey ?? item.pubkeyHex;
    if (typeof rawPub !== 'string') {
      throw new Error(`Participants allowlist entry #${i} is missing pubkey_hex`);
    }
    const pubkeyHex = rawPub.trim().replace(/^0x/i, '').toLowerCase();
    if (scheme === 'ed25519') {
      if (!/^[0-9a-f]{64}$/.test(pubkeyHex)) {
        throw new Error(`Participants allowlist entry #${i} ed25519 pubkey_hex must be 64 lowercase hex chars`);
      }
      crypto.createPublicKey({
        key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(pubkeyHex, 'hex')]),
        format: 'der',
        type: 'spki',
      });
    } else {
      if (!/^0[23][0-9a-f]{64}$/.test(pubkeyHex)) {
        throw new Error(
          `Participants allowlist entry #${i} secp256k1 pubkey_hex must be 33-byte compressed hex (66 hex chars starting with 02 or 03)`,
        );
      }
      crypto.createPublicKey({
        key: Buffer.concat([SECP256K1_SPKI_COMPRESSED_PREFIX, Buffer.from(pubkeyHex, 'hex')]),
        format: 'der',
        type: 'spki',
      });
    }

    const rawId = item.participant_id ?? item.participantId ?? `${scheme}:${pubkeyHex}`;
    const participantId = sanitizeCeremonyIdentifier(`allowlist[${i}].participant_id`, rawId);
    const cleanName =
      item.name !== undefined && item.name !== null && String(item.name).trim() !== ''
        ? sanitizeCeremonyIdentifier(`allowlist[${i}].name`, String(item.name))
        : undefined;
    const required = item.required !== false;

    const normPubKey = `${scheme}:${pubkeyHex}`;
    if (seenIds.has(participantId)) {
      throw new Error(`Duplicate participant_id ${JSON.stringify(participantId)} in participants allowlist`);
    }
    if (seenPubs.has(normPubKey)) {
      throw new Error(`Duplicate public key ${normPubKey} in participants allowlist`);
    }
    if (cleanName !== undefined && seenNames.has(cleanName)) {
      throw new Error(`Duplicate name ${JSON.stringify(cleanName)} in participants allowlist`);
    }
    seenIds.add(participantId);
    seenPubs.add(normPubKey);
    if (cleanName !== undefined) seenNames.add(cleanName);

    normalized.push({
      participant_id: participantId,
      ...(cleanName !== undefined ? { name: cleanName } : {}),
      scheme,
      pubkey_hex: pubkeyHex,
      required,
    });
  }

  const requiredCount = normalized.filter((p) => p.required).length;
  if (requiredCount < minParticipants) {
    throw new Error(
      `Participants allowlist must mark at least ${minParticipants} participants as required, got ${requiredCount}`,
    );
  }

  const canonical = canonicalJsonString(normalized);
  const sha256 = sha256Hex(Buffer.from(canonical, 'utf8'));
  return {
    participants: normalized,
    sha256,
  };
}

export function buildContributionSignPayload({
  circuitName,
  r1csSha256,
  prevTranscriptEntrySha256,
  contributionIndex,
  prevZkeySha256,
  newZkeySha256,
  participantId,
  contributedAt,
}) {
  if (!Number.isSafeInteger(contributionIndex) || contributionIndex < 1) {
    throw new Error(`Invalid contribution_index ${contributionIndex}`);
  }
  if (!HEX64_CLEAN_RE.test(prevZkeySha256) || !HEX64_CLEAN_RE.test(newZkeySha256)) {
    throw new Error('prev_zkey_sha256 and new_zkey_sha256 must be 64-char lowercase hex');
  }
  if (!HEX64_CLEAN_RE.test(r1csSha256)) {
    throw new Error('r1cs_sha256 must be 64-char lowercase hex');
  }
  if (!HEX64_CLEAN_RE.test(prevTranscriptEntrySha256)) {
    throw new Error('prev_transcript_entry_sha256 must be 64-char lowercase hex');
  }
  parseTimestampMsStrict('contributed_at', contributedAt);
  const cleanCircuitName = sanitizeCeremonyIdentifier('circuit_name', circuitName);
  const cleanId = sanitizeCeremonyIdentifier('participant_id', participantId);
  return canonicalJsonString({
    circuit_name: cleanCircuitName,
    contributed_at: contributedAt.trim(),
    contribution_index: contributionIndex,
    new_zkey_sha256: newZkeySha256,
    participant_id: cleanId,
    prev_transcript_entry_sha256: prevTranscriptEntrySha256,
    prev_zkey_sha256: prevZkeySha256,
    r1cs_sha256: r1csSha256,
  });
}

function assertSecureSecretFilePermissions(resolvedFile, label) {
  const st = fs.statSync(resolvedFile);
  if (!st.isFile()) {
    throw new Error(`${label} path is not a regular file: ${resolvedFile}`);
  }
  if (process.platform !== 'win32' && (st.mode & 0o077) !== 0) {
    const modeOctal = (st.mode & 0o777).toString(8).padStart(4, '0');
    throw new Error(
      `${label} file ${resolvedFile} has insecure permissions ${modeOctal} (group/other access bits set); restrict with chmod 0600`,
    );
  }
}

function decodeRawSecretBuffer(rawBuf, label) {
  let start = 0;
  let end = rawBuf.length;
  const isWs = (b) => b === 0x20 || b === 0x09 || b === 0x0a || b === 0x0d;
  while (start < end && isWs(rawBuf[start])) start++;
  while (end > start && isWs(rawBuf[end - 1])) end--;
  if (end <= start) {
    throw new Error(`${label} secret is empty`);
  }

  let hexStart = start;
  if (
    end - hexStart >= 4 &&
    rawBuf[hexStart] === 0x30 &&
    (rawBuf[hexStart + 1] === 0x78 || rawBuf[hexStart + 1] === 0x58)
  ) {
    hexStart += 2;
  }
  const hexLen = end - hexStart;
  let allHex = hexLen > 0 && hexLen % 2 === 0;
  if (allHex) {
    for (let i = hexStart; i < end; i++) {
      const c = rawBuf[i];
      const ok = (c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x46) || (c >= 0x61 && c <= 0x66);
      if (!ok) {
        allHex = false;
        break;
      }
    }
  }
  if (allHex) {
    const out = Buffer.alloc(hexLen / 2);
    const nibble = (c) => (c <= 0x39 ? c - 0x30 : c <= 0x46 ? c - 0x41 + 10 : c - 0x61 + 10);
    for (let j = 0; j < out.length; j++) {
      out[j] = (nibble(rawBuf[hexStart + j * 2]) << 4) | nibble(rawBuf[hexStart + j * 2 + 1]);
    }
    return out;
  }

  const out = Buffer.alloc(end - start);
  rawBuf.copy(out, 0, start, end);
  return out;
}

function resolveSecretValueBuffer(
  label,
  fileFlagName,
  optValue,
  fileOptPath,
  defaultEnvVar,
  allowInsecureCliSecrets = false,
) {
  if (fileOptPath !== undefined && fileOptPath !== '') {
    const resolvedFile = path.resolve(String(fileOptPath));
    if (!fs.existsSync(resolvedFile)) {
      throw new Error(`${label} file does not exist: ${resolvedFile}`);
    }
    assertSecureSecretFilePermissions(resolvedFile, fileFlagName);
    const rawFileBuf = fs.readFileSync(resolvedFile);
    try {
      return decodeRawSecretBuffer(rawFileBuf, fileFlagName);
    } finally {
      rawFileBuf.fill(0);
    }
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

  if (allowInsecureCliSecrets !== true) {
    throw new Error(
      `Plaintext ${label} on the command line is forbidden by default (visible in OS process listings); ` +
        `use ${fileFlagName} <chmod-0600-path> or ${label} env:CEREMONY_* (or pass --allow-insecure-cli-secrets only for isolated local tests)`,
    );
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
  circuitName,
  r1csSha256,
  prevTranscriptEntrySha256,
  contributionIndex,
  prevZkeySha256,
  newZkeySha256,
  participantId,
  contributedAt,
}) {
  if (!(signingKeyBytes instanceof Uint8Array) || signingKeyBytes.length !== 32) {
    throw new Error(
      `Participant signing key for ${signatureScheme} must be a 32-byte private key (64 hex chars), got ${signingKeyBytes?.length ?? 0} bytes`,
    );
  }
  const scheme = String(signatureScheme).toLowerCase();
  if (scheme !== 'ed25519' && scheme !== 'secp256k1') {
    throw new Error(
      `Unsupported participant signature scheme ${JSON.stringify(signatureScheme)} (expected 'ed25519' or 'secp256k1')`,
    );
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
    circuitName,
    r1csSha256,
    prevTranscriptEntrySha256,
    contributionIndex,
    prevZkeySha256,
    newZkeySha256,
    participantId: cleanParticipantId,
    contributedAt,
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
  circuitName,
  r1csSha256,
  prevTranscriptEntrySha256,
  contributionIndex,
  prevZkeySha256,
  newZkeySha256,
  contributedAt,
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
      circuitName,
      r1csSha256,
      prevTranscriptEntrySha256,
      contributionIndex,
      prevZkeySha256,
      newZkeySha256,
      participantId,
      contributedAt,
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

export function bitcoinCompactTargetFromBits(nBits) {
  if (!Number.isInteger(nBits) || nBits <= 0 || nBits > 0xffff_ffff) {
    throw new Error(`Invalid Bitcoin compact nBits: ${nBits}`);
  }
  const exponent = (nBits >>> 24) & 0xff;
  const mantissa = nBits & 0x007f_ffff;
  const isNegative = (nBits & 0x0080_0000) !== 0 && mantissa !== 0;
  if (isNegative || mantissa === 0 || exponent === 0 || exponent > 32) {
    throw new Error(`Invalid or out-of-range Bitcoin compact target nBits=0x${nBits.toString(16)}`);
  }
  if (exponent <= 3) {
    return BigInt(mantissa >>> (8 * (3 - exponent)));
  }
  return BigInt(mantissa) << BigInt(8 * (exponent - 3));
}

const MAX_PRODUCTION_BITCOIN_TARGET = bitcoinCompactTargetFromBits(BITCOIN_DIFFICULTY_1_NBITS);

function parseTimestampMsStrict(label, rawIso) {
  if (typeof rawIso !== 'string' || rawIso.trim() === '') {
    throw new Error(`Missing ISO-8601 timestamp for ${label}`);
  }
  const ms = Date.parse(rawIso);
  if (!Number.isFinite(ms) || ms <= 0) {
    throw new Error(`Malformed ISO-8601 timestamp for ${label}: ${JSON.stringify(rawIso)}`);
  }
  return ms;
}

/**
 * Cryptographically verifies an external public randomness beacon and enforces strict post-contribution
 * causal ordering (`beaconTimestampMs > lastContributionTimestampMs`):
 *  - `drand`: verifies real BLS12-381 pairing signature against pinned League of Entropy Quicknet
 *    (`bls-unchained-g1-rfc9380`) or Default (`pedersen-bls-chained`) public key using `@noble/curves/bls12-381`,
 *    verifies `randomness == SHA-256(signature)`, and enforces `round_time > lastContributionTimestamp`;
 *  - `bitcoin-block`: requires the full 80-byte (`160` hex char) raw Bitcoin block header, verifies
 *    `doubleSHA256(header80)` matches `--beacon-hex`, satisfies `hash <= compactTargetFromBits(nBits)`
 *    (real Proof-of-Work <= Difficulty-1 target ceiling), and enforces `header.timestamp > lastContributionTimestamp`.
 */
export function validatePublicRandomnessBeacon({
  beaconSource,
  beaconHex,
  beaconRound,
  beaconSignature,
  beaconPreviousSignature,
  beaconChainHash,
  beaconDrandPubkey,
  beaconGenesisTimeSec,
  beaconPeriodSec,
  beaconBlockHeight,
  beaconHeaderHex,
  lastContributionTimestamp,
  allowDevCustomBeacon = false,
  trustedDrandNetworks = PINNED_DRAND_NETWORKS,
  maxBitcoinTarget = MAX_PRODUCTION_BITCOIN_TARGET,
}) {
  const source = typeof beaconSource === 'string' ? beaconSource.trim().toLowerCase() : '';
  if (source !== 'drand' && source !== 'bitcoin-block') {
    throw new Error(
      `External public randomness beacon source is required (--beacon-source drand|bitcoin-block); got ${JSON.stringify(beaconSource)}`,
    );
  }

  const lastContribMs =
    lastContributionTimestamp !== undefined && lastContributionTimestamp !== null
      ? typeof lastContributionTimestamp === 'number'
        ? lastContributionTimestamp
        : parseTimestampMsStrict('last contribution timestamp', String(lastContributionTimestamp))
      : undefined;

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

    let network;
    let usedCustomDrandKey = false;
    const requestedChainHash =
      beaconChainHash !== undefined && beaconChainHash !== ''
        ? String(beaconChainHash).trim().replace(/^0x/i, '').toLowerCase()
        : cleanSig.length === 96
          ? DRAND_QUICKNET_CHAIN_HASH
          : DRAND_DEFAULT_CHAIN_HASH;
    if (!HEX64_CLEAN_RE.test(requestedChainHash)) {
      throw new Error('--beacon-chain-hash must be 64 lowercase hex chars');
    }

    if (beaconDrandPubkey !== undefined && beaconDrandPubkey !== '') {
      const cleanCustomPub = String(beaconDrandPubkey).trim().replace(/^0x/i, '').toLowerCase();
      const pinned = trustedDrandNetworks.get(requestedChainHash);
      if (pinned && pinned.publicKeyHex === cleanCustomPub) {
        network = pinned;
      } else {
        if (!allowDevCustomBeacon) {
          throw new Error(
            'Custom --beacon-drand-pubkey is forbidden for production ceremonies; use a pinned League of Entropy drand chain or pass --allow-adhoc-participants / --allow-untrusted-dev-ptau for non-production dev mode',
          );
        }
        usedCustomDrandKey = true;
        const isShortG1 = cleanSig.length === 96;
        if (isShortG1 && !/^[0-9a-f]{192}$/.test(cleanCustomPub)) {
          throw new Error('Custom G1-signature drand public key must be 96-byte compressed G2 hex (192 hex chars)');
        }
        if (!isShortG1 && !/^[0-9a-f]{96}$/.test(cleanCustomPub)) {
          throw new Error('Custom G2-signature drand public key must be 48-byte compressed G1 hex (96 hex chars)');
        }
        const genSec = beaconGenesisTimeSec !== undefined ? Number(beaconGenesisTimeSec) : 1692803367;
        const perSec = beaconPeriodSec !== undefined ? Number(beaconPeriodSec) : 3;
        if (!Number.isSafeInteger(genSec) || genSec <= 0 || !Number.isSafeInteger(perSec) || perSec <= 0) {
          throw new Error('Invalid custom drand genesisTimeSec / periodSec');
        }
        network = {
          name: 'custom-dev-drand',
          chainHash: requestedChainHash,
          scheme: isShortG1 ? 'bls-unchained-g1-rfc9380' : 'pedersen-bls-chained',
          publicKeyHex: cleanCustomPub,
          genesisTimeSec: genSec,
          periodSec: perSec,
          dst: isShortG1
            ? 'BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_'
            : 'BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_',
        };
      }
    } else {
      network = trustedDrandNetworks.get(requestedChainHash);
      if (!network) {
        throw new Error(
          `Unknown drand --beacon-chain-hash ${requestedChainHash}; expected pinned League of Entropy Quicknet (${DRAND_QUICKNET_CHAIN_HASH}) or Default (${DRAND_DEFAULT_CHAIN_HASH})`,
        );
      }
    }

    const roundBuf = Buffer.alloc(8);
    roundBuf.writeBigUInt64BE(BigInt(round));
    let blsValid = false;
    let cleanPrevSig;

    if (network.scheme === 'bls-unchained-g1-rfc9380') {
      if (cleanSig.length !== 96) {
        throw new Error(`drand network ${network.name} requires a 48-byte (96-hex) G1 signature`);
      }
      const msgDigest = sha256Bytes(roundBuf);
      try {
        const hm = bls12_381.shortSignatures.hash(msgDigest, network.dst);
        blsValid = bls12_381.shortSignatures.verify(cleanSig, hm, network.publicKeyHex);
      } catch (err) {
        throw new Error(`drand BLS12-381 G1 verification error: ${err instanceof Error ? err.message : String(err)}`);
      }
    } else {
      if (cleanSig.length !== 192) {
        throw new Error(`drand network ${network.name} requires a 96-byte (192-hex) G2 signature`);
      }
      if (typeof beaconPreviousSignature !== 'string' || beaconPreviousSignature.trim() === '') {
        throw new Error('Chained drand network requires --beacon-prev-signature <96B-hex>');
      }
      cleanPrevSig = beaconPreviousSignature.trim().replace(/^0x/i, '').toLowerCase();
      if (!/^[0-9a-f]{192}$/.test(cleanPrevSig)) {
        throw new Error('--beacon-prev-signature must be 96 bytes (192 hex chars)');
      }
      const msgDigest = sha256Bytes(Buffer.concat([Buffer.from(cleanPrevSig, 'hex'), roundBuf]));
      try {
        const hm = bls12_381.longSignatures.hash(msgDigest, network.dst);
        blsValid = bls12_381.longSignatures.verify(cleanSig, hm, network.publicKeyHex);
      } catch (err) {
        throw new Error(`drand BLS12-381 G2 verification error: ${err instanceof Error ? err.message : String(err)}`);
      }
    }

    if (!blsValid) {
      throw new Error(
        `drand BLS12-381 signature verification FAILED for round ${round} against ${network.name} public key ${network.publicKeyHex.slice(0, 16)}...`,
      );
    }

    const roundTimeSec = network.genesisTimeSec + (round - 1) * network.periodSec;
    const roundTimeMs = roundTimeSec * 1000;
    if (lastContribMs !== undefined && !(roundTimeMs > lastContribMs)) {
      throw new Error(
        `drand beacon round ${round} timestamp (${new Date(roundTimeMs).toISOString()}) must be strictly AFTER last contribution timestamp (${new Date(lastContribMs).toISOString()})`,
      );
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

    return {
      source: 'drand',
      beaconHex: derivedRandomness,
      beaconTimestampSec: roundTimeSec,
      beaconTimestampIso: new Date(roundTimeMs).toISOString(),
      drandRound: round,
      drandSignature: cleanSig,
      ...(cleanPrevSig ? { drandPreviousSignature: cleanPrevSig } : {}),
      drandChainHash: network.chainHash,
      ...(usedCustomDrandKey
        ? {
            customDrandPubkey: network.publicKeyHex,
            drandGenesisTimeSec: network.genesisTimeSec,
            drandPeriodSec: network.periodSec,
          }
        : {}),
      usedCustomDevBeacon: usedCustomDrandKey,
    };
  }

  // source === 'bitcoin-block' (non-production / dev ceremonies only — R3-SDK-04)
  if (!allowDevCustomBeacon) {
    throw new Error(
      'bitcoin-block self-contained PoW headers cannot prove Bitcoin mainnet canonical chain inclusion offline and are forbidden for production ceremonies; use --beacon-source drand for production_ready ceremonies (or pass --allow-untrusted-dev-ptau / --allow-adhoc-participants for non-production dev mode)',
    );
  }
  const height = Number(beaconBlockHeight);
  if (!Number.isSafeInteger(height) || height <= 0) {
    throw new Error(
      `bitcoin-block beacon requires a positive integer --beacon-height, got ${JSON.stringify(beaconBlockHeight)}`,
    );
  }
  if (typeof beaconHeaderHex !== 'string' || beaconHeaderHex.trim() === '') {
    throw new Error(
      'bitcoin-block beacon requires --beacon-header-hex <160-hex-char-80-byte-raw-block-header> for Proof-of-Work verification',
    );
  }
  const cleanHeaderHex = beaconHeaderHex.trim().replace(/^0x/i, '').toLowerCase();
  if (!/^[0-9a-f]{160}$/.test(cleanHeaderHex)) {
    throw new Error(
      `bitcoin-block --beacon-header-hex must be an 80-byte (160-hex-char) raw Bitcoin block header, got length ${cleanHeaderHex.length}`,
    );
  }
  const headerBuf = Buffer.from(cleanHeaderHex, 'hex');
  const headerTimestampSec = headerBuf.readUInt32LE(68);
  const headerNBits = headerBuf.readUInt32LE(72);
  const target = bitcoinCompactTargetFromBits(headerNBits);
  const effectiveMaxTarget = allowDevCustomBeacon ? maxBitcoinTarget : MAX_PRODUCTION_BITCOIN_TARGET;
  if (target > effectiveMaxTarget) {
    throw new Error(
      `bitcoin-block compact target nBits=0x${headerNBits.toString(16)} exceeds allowed maximum target ceiling (insufficient Proof-of-Work difficulty)`,
    );
  }

  const doubleShaLE = sha256Bytes(sha256Bytes(headerBuf));
  const blockHashHex = Buffer.from(doubleShaLE).reverse().toString('hex');
  const blockHashBigInt = BigInt(`0x${blockHashHex}`);
  if (blockHashBigInt > target) {
    throw new Error(
      `bitcoin-block Proof-of-Work verification FAILED: block hash 0x${blockHashHex} > target 0x${target.toString(16)}`,
    );
  }

  if (beaconHex !== undefined && beaconHex !== '') {
    const cleanExplicit = normalizeBeaconHex32(beaconHex);
    if (cleanExplicit !== blockHashHex) {
      throw new Error(
        `bitcoin-block hash mismatch: --beacon-hex (${cleanExplicit}) != doubleSHA256(header80) (${blockHashHex})`,
      );
    }
  }

  const headerTimeMs = headerTimestampSec * 1000;
  if (lastContribMs !== undefined && !(headerTimeMs > lastContribMs)) {
    throw new Error(
      `bitcoin-block #${height} header timestamp (${new Date(headerTimeMs).toISOString()}) must be strictly AFTER last contribution timestamp (${new Date(lastContribMs).toISOString()})`,
    );
  }

  return {
    source: 'bitcoin-block',
    beaconHex: blockHashHex,
    beaconTimestampSec: headerTimestampSec,
    beaconTimestampIso: new Date(headerTimeMs).toISOString(),
    bitcoinBlockHeight: height,
    bitcoinBlockHash: blockHashHex,
    bitcoinHeaderHex: cleanHeaderHex,
    bitcoinNBits: headerNBits,
    usedCustomDevBeacon: true,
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

export function validateSignedContributions(
  contribEntries,
  minContributions = DEFAULT_MIN_CEREMONY_CONTRIBUTIONS,
  context = {},
) {
  if (!Number.isSafeInteger(minContributions) || minContributions < 1) {
    throw new Error(`minContributions must be a positive integer, got ${minContributions}`);
  }
  if (contribEntries.length < minContributions) {
    throw new Error(
      `At least ${minContributions} distinct signed Phase-2 contributions are required, got ${contribEntries.length}`,
    );
  }
  const { circuitName, r1csSha256, participantsAllowlist } = context;
  const allowlistByKey =
    Array.isArray(participantsAllowlist) && participantsAllowlist.length > 0
      ? new Map(participantsAllowlist.map((p) => [`${p.scheme}:${p.pubkey_hex}`, p]))
      : null;

  const seenParticipantIds = new Set();
  const seenPubkeys = new Set();
  const seenNames = new Set();
  let prevTimestampMs = 0;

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
    const tsMs = parseTimestampMsStrict(`contribution #${c.contributionIndex}`, c.contributedAt ?? c.timestamp);
    if (tsMs < prevTimestampMs) {
      throw new Error(
        `Contribution #${c.contributionIndex} timestamp (${c.contributedAt ?? c.timestamp}) precedes earlier contribution`,
      );
    }
    prevTimestampMs = tsMs;

    const schemeLower = String(c.signatureScheme).toLowerCase();
    const pubLower = String(c.participantPubkey).toLowerCase();
    const normPub = `${schemeLower}:${pubLower}`;
    if (seenParticipantIds.has(c.participantId)) {
      throw new Error(`Duplicate participant_id ${JSON.stringify(c.participantId)} across ceremony contributions`);
    }
    if (seenPubkeys.has(normPub)) {
      throw new Error(`Duplicate participant public key ${JSON.stringify(normPub)} across ceremony contributions`);
    }
    if (seenNames.has(c.contributorName)) {
      throw new Error(`Duplicate contributorName ${JSON.stringify(c.contributorName)} across ceremony contributions`);
    }

    if (allowlistByKey !== null) {
      const allowed = allowlistByKey.get(normPub);
      if (!allowed) {
        throw new Error(
          `Contribution #${c.contributionIndex} public key ${normPub} is NOT in the pre-registered participants allowlist`,
        );
      }
      if (allowed.participant_id !== c.participantId) {
        throw new Error(
          `Contribution #${c.contributionIndex} participant_id ${JSON.stringify(c.participantId)} does not match allowlisted id ${JSON.stringify(allowed.participant_id)}`,
        );
      }
      if (allowed.name !== undefined && allowed.name !== c.contributorName) {
        throw new Error(
          `Contribution #${c.contributionIndex} contributorName ${JSON.stringify(c.contributorName)} does not match allowlisted name ${JSON.stringify(allowed.name)}`,
        );
      }
    }

    const expectedCircuitName = circuitName ?? c.circuitName;
    const expectedR1csSha = r1csSha256 ?? c.r1csSha256;
    if (!expectedCircuitName || !expectedR1csSha || !c.prevTranscriptHash) {
      throw new Error(`Contribution #${c.contributionIndex} is missing circuitName / r1csSha256 / prevTranscriptHash binding`);
    }
    if (c.circuitName && circuitName && c.circuitName !== circuitName) {
      throw new Error(`Contribution #${c.contributionIndex} circuitName (${c.circuitName}) != transcript (${circuitName})`);
    }
    if (c.r1csSha256 && r1csSha256 && c.r1csSha256 !== r1csSha256) {
      throw new Error(`Contribution #${c.contributionIndex} r1csSha256 (${c.r1csSha256}) != transcript (${r1csSha256})`);
    }

    const signedTimestamp = c.contributedAt ?? c.timestamp;
    const sigValid = verifyContributionAttestation({
      signatureScheme: c.signatureScheme,
      participantId: c.participantId,
      participantPubkey: c.participantPubkey,
      participantSignature: c.participantSignature,
      circuitName: expectedCircuitName,
      r1csSha256: expectedR1csSha,
      prevTranscriptEntrySha256: c.prevTranscriptHash,
      contributionIndex: c.contributionIndex,
      prevZkeySha256: c.inputZkeySha256,
      newZkeySha256: c.outputZkeySha256,
      contributedAt: signedTimestamp,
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

  if (allowlistByKey !== null) {
    for (const allowed of participantsAllowlist) {
      if (allowed.required !== false) {
        const key = `${allowed.scheme}:${allowed.pubkey_hex}`;
        if (!seenPubkeys.has(key)) {
          throw new Error(
            `Required allowlisted participant ${JSON.stringify(allowed.participant_id)} (${key}) is missing from ceremony contributions`,
          );
        }
      }
    }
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

function resolveUserEntropyBuffer(entropyOpt, entropyFileOpt, allowInsecureCliSecrets = false) {
  const buf = resolveSecretValueBuffer(
    '--entropy',
    '--entropy-file',
    entropyOpt,
    entropyFileOpt,
    'TRUEOPEN_CEREMONY_ENTROPY',
    allowInsecureCliSecrets,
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
    throw new Error(
      `--beacon-iter ${beaconIter} must be either an exponent in [10, 32] or a power of 2 in [1024, 2^32]`,
    );
  }
  return exp;
}

function normalizeBeaconHex32(beaconHex) {
  if (typeof beaconHex !== 'string' || beaconHex.trim() === '') {
    throw new Error('--beacon-hex <hex32> is required');
  }
  const cleaned = beaconHex.trim().replace(/^0x/i, '').toLowerCase();
  if (!HEX64_CLEAN_RE.test(cleaned)) {
    throw new Error(
      `--beacon-hex must be a 32-byte (64-hex-char) public randomness value, got ${JSON.stringify(beaconHex)}`,
    );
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
  participantsAllowlistPath,
  participantsAllowlist,
  circuitName = DEFAULT_CIRCUIT_NAME,
  allowUntrustedDevPtau = false,
  allowAdhocParticipants = false,
  trustedPtauAllowlist = TRUSTED_PHASE1_PTAU_ALLOWLIST,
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
  const isTrustedPtau = trustedPtauAllowlist.has(ptauSha256);

  if (!isTrustedPtau && allowUntrustedDevPtau !== true) {
    throw new Error(
      `Untrusted Phase-1 Powers-of-Tau (.ptau) SHA-256 ${ptauSha256} is not in TRUSTED_PHASE1_PTAU_ALLOWLIST; ` +
        'pass --allow-untrusted-dev-ptau only for non-production development testing (marks production_ready: false)',
    );
  }

  let parsedAllowlist = null;
  const allowlistInput = participantsAllowlist ?? participantsAllowlistPath;
  if (allowlistInput !== undefined && allowlistInput !== '') {
    parsedAllowlist = parseParticipantsAllowlist(allowlistInput, DEFAULT_MIN_CEREMONY_CONTRIBUTIONS);
  } else if (allowAdhocParticipants !== true) {
    throw new Error(
      'Production ceremonies require --participants-allowlist <path.json> with >= 2 pre-registered distinct participant public keys (pass --allow-adhoc-participants only for non-production dev tests, which forces production_ready: false)',
    );
  }

  const resolvedOutDir = path.resolve(outDir);
  fs.mkdirSync(resolvedOutDir, { recursive: true });

  const transcriptPath = path.join(resolvedOutDir, TRANSCRIPT_FILENAME);
  if (fs.existsSync(transcriptPath)) {
    throw new Error(`Ceremony transcript already exists at ${transcriptPath}; use an empty --out-dir`);
  }

  const snarkjs = await getSnarkjs();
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
    adhocParticipants: parsedAllowlist === null,
    ...(parsedAllowlist !== null ? { participantsAllowlistSha256: parsedAllowlist.sha256 } : {}),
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
    adhocParticipants: parsedAllowlist === null,
    ...(parsedAllowlist !== null
      ? {
          participantsAllowlistSha256: parsedAllowlist.sha256,
          participantsAllowlist: parsedAllowlist.participants,
        }
      : {}),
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
  contributedAt,
  allowInsecureCliSecrets = false,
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
    '--signing-key-file',
    signingKey,
    signingKeyFile,
    'TRUEOPEN_CEREMONY_SIGNING_KEY',
    allowInsecureCliSecrets,
  );
  if (signingKeyBuf.length !== 32) {
    signingKeyBuf.fill(0);
    throw new Error(
      'Each ceremony participant MUST sign their contribution with a 32-byte ed25519/secp256k1 private key (--signing-key-file <0600-path> or --signing-key env:CEREMONY_*)',
    );
  }

  try {
    const scheme = String(signatureScheme).toLowerCase();
    const derivedPubHex = deriveParticipantPublicKeyHex(scheme, signingKeyBuf);
    const resolvedId = sanitizeCeremonyIdentifier(
      'participant_id',
      participantId || `${scheme}:${derivedPubHex}`,
    );

    if (Array.isArray(transcript.participantsAllowlist) && transcript.participantsAllowlist.length > 0) {
      const match = transcript.participantsAllowlist.find(
        (p) => p.scheme === scheme && p.pubkey_hex === derivedPubHex,
      );
      if (!match) {
        throw new Error(
          `Participant public key ${scheme}:${derivedPubHex} is NOT authorized by this ceremony's pinned participants allowlist`,
        );
      }
      if (match.participant_id !== resolvedId) {
        throw new Error(
          `Participant ID ${JSON.stringify(resolvedId)} does not match allowlisted participant_id ${JSON.stringify(match.participant_id)}`,
        );
      }
      if (match.name !== undefined && match.name !== cleanName) {
        throw new Error(
          `Contributor name ${JSON.stringify(cleanName)} does not match allowlisted name ${JSON.stringify(match.name)}`,
        );
      }
    }

    const existingContribs = transcript.entries.filter((e) => e.kind === 'contribute');
    for (const prev of existingContribs) {
      if (prev.contributorName === cleanName) {
        throw new Error(`Duplicate contributor name ${JSON.stringify(cleanName)} is forbidden`);
      }
      if (prev.participantId === resolvedId) {
        throw new Error(`Duplicate participant_id ${JSON.stringify(resolvedId)} across contributions`);
      }
      if (
        String(prev.signatureScheme).toLowerCase() === scheme &&
        String(prev.participantPubkey).toLowerCase() === derivedPubHex
      ) {
        throw new Error('Duplicate participant signing key across contributions is forbidden');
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
    const userEntropyBuf = resolveUserEntropyBuffer(entropy, entropyFile, allowInsecureCliSecrets);
    const mixedDigest = crypto
      .createHash('sha512')
      .update('TRUEOPEN_GROTH16_PHASE2_ENTROPY_V1')
      .update(csprngBytes)
      .update(Buffer.from([userEntropyBuf.length > 0 ? 1 : 0]))
      .update(userEntropyBuf)
      .digest();

    let contributionHashBytes;
    try {
      const snarkjs = await getSnarkjs();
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
    const prevTranscriptHash = transcript.headTranscriptHash;
    const timestamp = (contributedAt ?? new Date().toISOString()).trim();
    parseTimestampMsStrict('contributedAt', timestamp);

    const attestation = signContributionAttestation({
      signatureScheme: scheme,
      signingKeyBytes: signingKeyBuf,
      circuitName: transcript.circuitName,
      r1csSha256: transcript.r1csSha256,
      prevTranscriptEntrySha256: prevTranscriptHash,
      contributionIndex,
      prevZkeySha256: actualPrevSha,
      newZkeySha256: outputZkeySha256,
      participantId: resolvedId,
      contributedAt: timestamp,
    });

    const entryCore = {
      index: transcript.entries.length,
      kind: 'contribute',
      prevTranscriptHash,
      circuitName: transcript.circuitName,
      r1csSha256: transcript.r1csSha256,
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
      contributedAt: timestamp,
      timestamp,
      ...(allowInsecureCliSecrets === true ? { used_insecure_cli_secrets: true } : {}),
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
      contributedAt: timestamp,
      entryHash: entry.entryHash,
    };
  } finally {
    signingKeyBuf.fill(0);
  }
}

export async function ceremonyFinalize({
  dir,
  participantsAllowlistPath,
  participantsAllowlist,
  allowAdhocParticipants = false,
  beaconSource,
  beaconHex,
  beaconRound,
  beaconSignature,
  beaconPreviousSignature,
  beaconChainHash,
  beaconDrandPubkey,
  beaconGenesisTimeSec,
  beaconPeriodSec,
  beaconBlockHeight,
  beaconHeaderHex,
  beaconIter = 10,
  minContributions = DEFAULT_MIN_CEREMONY_CONTRIBUTIONS,
  outArtifactsDir,
  trustedPtauAllowlist = TRUSTED_PHASE1_PTAU_ALLOWLIST,
  trustedDrandNetworks = PINNED_DRAND_NETWORKS,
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

  let effectiveAllowlist = null;
  let effectiveAllowlistSha256 = null;
  const allowlistInput = participantsAllowlist ?? participantsAllowlistPath;
  if (allowlistInput !== undefined && allowlistInput !== '') {
    const parsed = parseParticipantsAllowlist(allowlistInput, minContribsNum);
    if (
      transcript.participantsAllowlistSha256 &&
      transcript.participantsAllowlistSha256 !== parsed.sha256
    ) {
      throw new Error(
        `Participants allowlist SHA-256 (${parsed.sha256}) does not match allowlist pinned at ceremony init (${transcript.participantsAllowlistSha256})`,
      );
    }
    effectiveAllowlist = parsed.participants;
    effectiveAllowlistSha256 = parsed.sha256;
  } else if (Array.isArray(transcript.participantsAllowlist) && transcript.participantsAllowlistSha256) {
    const parsed = parseParticipantsAllowlist(transcript.participantsAllowlist, minContribsNum);
    effectiveAllowlist = parsed.participants;
    effectiveAllowlistSha256 = parsed.sha256;
  } else if (allowAdhocParticipants !== true && transcript.adhocParticipants !== true) {
    throw new Error(
      'Production ceremony finalize requires --participants-allowlist <path.json> (or pass --allow-adhoc-participants for non-production dev mode)',
    );
  }

  const contribEntries = transcript.entries.filter((e) => e.kind === 'contribute');
  validateSignedContributions(contribEntries, minContribsNum, {
    circuitName: transcript.circuitName,
    r1csSha256: transcript.r1csSha256,
    participantsAllowlist: effectiveAllowlist,
  });

  const lastContrib = contribEntries[contribEntries.length - 1];
  const lastContribTimestamp = lastContrib.contributedAt ?? lastContrib.timestamp;
  const anyInsecureCliSecrets = contribEntries.some((c) => c.used_insecure_cli_secrets === true);
  const isTrustedPtau =
    transcript.untrustedDevPtau !== true && trustedPtauAllowlist.has(transcript.ptauSha256);
  const isDevMode =
    !isTrustedPtau ||
    effectiveAllowlist === null ||
    allowAdhocParticipants === true ||
    anyInsecureCliSecrets;

  const verifiedBeacon = validatePublicRandomnessBeacon({
    beaconSource,
    beaconHex,
    beaconRound,
    beaconSignature,
    beaconPreviousSignature,
    beaconChainHash,
    beaconDrandPubkey,
    beaconGenesisTimeSec,
    beaconPeriodSec,
    beaconBlockHeight,
    beaconHeaderHex,
    lastContributionTimestamp: lastContribTimestamp,
    allowDevCustomBeacon: isDevMode,
    trustedDrandNetworks,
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

  const snarkjs = await getSnarkjs();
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

  const hasAuthorizedAllowlist =
    effectiveAllowlist !== null &&
    effectiveAllowlistSha256 !== null &&
    transcript.adhocParticipants !== true &&
    allowAdhocParticipants !== true;
  const productionReady =
    isTrustedPtau &&
    hasAuthorizedAllowlist &&
    !anyInsecureCliSecrets &&
    verifiedBeacon.source === 'drand' &&
    !verifiedBeacon.usedCustomDevBeacon &&
    contribEntries.length >= DEFAULT_MIN_CEREMONY_CONTRIBUTIONS;

  const finalizeEntryCore = {
    index: transcript.entries.length,
    kind: 'finalize',
    prevTranscriptHash: transcript.headTranscriptHash,
    ...(effectiveAllowlistSha256 ? { participantsAllowlistSha256: effectiveAllowlistSha256 } : {}),
    beaconSource: verifiedBeacon.source,
    beaconHex: cleanBeaconHex,
    beaconTimestampSec: verifiedBeacon.beaconTimestampSec,
    beaconTimestampIso: verifiedBeacon.beaconTimestampIso,
    ...(verifiedBeacon.drandRound !== undefined ? { drandRound: verifiedBeacon.drandRound } : {}),
    ...(verifiedBeacon.drandSignature !== undefined ? { drandSignature: verifiedBeacon.drandSignature } : {}),
    ...(verifiedBeacon.drandPreviousSignature !== undefined
      ? { drandPreviousSignature: verifiedBeacon.drandPreviousSignature }
      : {}),
    ...(verifiedBeacon.drandChainHash !== undefined ? { drandChainHash: verifiedBeacon.drandChainHash } : {}),
    ...(verifiedBeacon.customDrandPubkey !== undefined
      ? {
          customDrandPubkey: verifiedBeacon.customDrandPubkey,
          drandGenesisTimeSec: verifiedBeacon.drandGenesisTimeSec,
          drandPeriodSec: verifiedBeacon.drandPeriodSec,
        }
      : {}),
    ...(verifiedBeacon.bitcoinBlockHeight !== undefined
      ? { bitcoinBlockHeight: verifiedBeacon.bitcoinBlockHeight }
      : {}),
    ...(verifiedBeacon.bitcoinHeaderHex !== undefined
      ? {
          bitcoinHeaderHex: verifiedBeacon.bitcoinHeaderHex,
          bitcoinNBits: verifiedBeacon.bitcoinNBits,
        }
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

  if (effectiveAllowlist !== null && !transcript.participantsAllowlist) {
    transcript.participantsAllowlist = effectiveAllowlist;
    transcript.participantsAllowlistSha256 = effectiveAllowlistSha256;
  }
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
    adhocParticipants: !hasAuthorizedAllowlist,
    ...(effectiveAllowlistSha256
      ? {
          participants_allowlist_sha256: effectiveAllowlistSha256,
          participantsAllowlistSha256: effectiveAllowlistSha256,
        }
      : {}),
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
      prevTranscriptHash: c.prevTranscriptHash,
      inputZkeySha256: c.inputZkeySha256,
      outputZkeyFile: c.outputZkeyFile,
      outputZkeySha256: c.outputZkeySha256,
      contributionHash: c.contributionHash,
      contributedAt: c.contributedAt ?? c.timestamp,
      timestamp: c.timestamp,
      ...(c.used_insecure_cli_secrets === true ? { used_insecure_cli_secrets: true } : {}),
    })),
    beacon: {
      source: verifiedBeacon.source,
      beaconHex: cleanBeaconHex,
      beaconTimestampSec: verifiedBeacon.beaconTimestampSec,
      beaconTimestampIso: verifiedBeacon.beaconTimestampIso,
      ...(verifiedBeacon.drandRound !== undefined ? { drandRound: verifiedBeacon.drandRound } : {}),
      ...(verifiedBeacon.drandSignature !== undefined ? { drandSignature: verifiedBeacon.drandSignature } : {}),
      ...(verifiedBeacon.drandPreviousSignature !== undefined
        ? { drandPreviousSignature: verifiedBeacon.drandPreviousSignature }
        : {}),
      ...(verifiedBeacon.drandChainHash !== undefined ? { drandChainHash: verifiedBeacon.drandChainHash } : {}),
      ...(verifiedBeacon.bitcoinBlockHeight !== undefined
        ? { bitcoinBlockHeight: verifiedBeacon.bitcoinBlockHeight }
        : {}),
      ...(verifiedBeacon.bitcoinHeaderHex !== undefined
        ? { bitcoinHeaderHex: verifiedBeacon.bitcoinHeaderHex, bitcoinNBits: verifiedBeacon.bitcoinNBits }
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
      '  node ceremony_phase2.mjs init --r1cs <path> --ptau <path> --out-dir <dir> --participants-allowlist <path.json> [--circuit-name <name>] [--allow-untrusted-dev-ptau] [--allow-adhoc-participants]',
      '  node ceremony_phase2.mjs contribute --dir <dir> --name <contributor> --signing-key-file <0600-path> [--sig-alg ed25519|secp256k1] [--participant-id <id>] [--entropy-file <0600-path>] [--signing-key env:CEREMONY_*] [--entropy env:CEREMONY_*]',
      '  node ceremony_phase2.mjs finalize --dir <dir> --participants-allowlist <path.json> --beacon-source <drand|bitcoin-block> [--beacon-round <n> --beacon-signature <hex> [--beacon-chain-hash <hex32>] | --beacon-height <n> --beacon-header-hex <80B-hex> [--beacon-hex <hex32>]] [--min-contributions <n>] [--beacon-iter <n>] [--out-artifacts-dir <dir>]',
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
        participantsAllowlistPath:
          typeof flags['participants-allowlist'] === 'string' ? flags['participants-allowlist'] : undefined,
        allowUntrustedDevPtau: flags['allow-untrusted-dev-ptau'] === true,
        allowAdhocParticipants: flags['allow-adhoc-participants'] === true,
        ...(typeof flags['circuit-name'] === 'string' ? { circuitName: flags['circuit-name'] } : {}),
      });
      console.log(
        `[ceremony:init] circuit=${res.transcript.circuitName} ptau_trusted=${res.transcript.ptauTrusted} allowlist_sha256=${res.transcript.participantsAllowlistSha256 ?? 'adhoc-dev'} constraints=${res.transcript.constraintCount} zkey0_sha256=${res.transcript.initialZkeySha256}`,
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
        allowInsecureCliSecrets: flags['allow-insecure-cli-secrets'] === true,
      });
      console.log(
        `[ceremony:contribute] #${res.contributionIndex} participant=${res.participantId} zkey=${path.basename(res.nextZkeyPath)} sha256=${res.outputZkeySha256} contribution_hash=${res.contributionHash}`,
      );
    } else if (subcommand === 'finalize') {
      const res = await ceremonyFinalize({
        dir: flags.dir,
        participantsAllowlistPath:
          typeof flags['participants-allowlist'] === 'string' ? flags['participants-allowlist'] : undefined,
        allowAdhocParticipants: flags['allow-adhoc-participants'] === true,
        beaconSource: flags['beacon-source'],
        beaconHex: typeof flags['beacon-hex'] === 'string' ? flags['beacon-hex'] : undefined,
        beaconRound: flags['beacon-round'],
        beaconSignature: typeof flags['beacon-signature'] === 'string' ? flags['beacon-signature'] : undefined,
        beaconPreviousSignature:
          typeof flags['beacon-prev-signature'] === 'string' ? flags['beacon-prev-signature'] : undefined,
        beaconChainHash: typeof flags['beacon-chain-hash'] === 'string' ? flags['beacon-chain-hash'] : undefined,
        beaconDrandPubkey: typeof flags['beacon-drand-pubkey'] === 'string' ? flags['beacon-drand-pubkey'] : undefined,
        beaconGenesisTimeSec: flags['beacon-genesis-time'],
        beaconPeriodSec: flags['beacon-period'],
        beaconBlockHeight: flags['beacon-height'],
        beaconHeaderHex: typeof flags['beacon-header-hex'] === 'string' ? flags['beacon-header-hex'] : undefined,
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
