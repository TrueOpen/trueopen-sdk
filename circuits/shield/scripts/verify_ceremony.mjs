#!/usr/bin/env node
/**
 * Independent Phase-2 Groth16 Trusted Setup Ceremony Verifier (`verify_ceremony.mjs`).
 *
 * Independently verifies:
 *  1. Phase-1 Powers-of-Tau (`.ptau`) SHA-256 membership in `TRUSTED_PHASE1_PTAU_ALLOWLIST`
 *     (refusing untrusted `.ptau` unless `--allow-untrusted-dev-ptau` is explicitly passed,
 *     and requiring `manifest.production_ready === false` whenever an untrusted dev ptau was used);
 *  2. Pre-registered participant public-key allowlist (`--participants-allowlist <path.json>`),
 *     requiring every required allowlisted contributor to have signed a valid contribution bound to
 *     `{circuit_name, contribution_index, new_zkey_sha256, participant_id, prev_transcript_entry_sha256, prev_zkey_sha256, r1cs_sha256}`
 *     (forcing `production_ready === false` if `--allow-adhoc-participants` was used);
 *  3. `ceremony_transcript.json` append-only hash chain (`prevTranscriptHash -> entryHash`)
 *     and every intermediate `.zkey` SHA-256;
 *  4. External public randomness beacon cryptographic verification (`drand` BLS12-381 signature
 *     against pinned League of Entropy public key or `bitcoin-block` 80-byte block header PoW target)
 *     and strict causal ordering (`beacon_timestamp > last_contribution.contributed_at`);
 *  5. `snarkjs.zKey.verifyFromR1cs(r1csPath, ptauPath, finalZkeyPath)` full cryptographic MPC
 *     and public randomness beacon verification against `.r1cs` and `.ptau`;
 *  6. Deterministic re-export of `verification_key.json` & canonical gnark BN254 `.vk.bin`
 *     byte-for-byte digest equality and rejection of known dev artifacts.
 *
 * Exits non-zero on any mismatch.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  DEFAULT_MIN_CEREMONY_CONTRIBUTIONS,
  FINAL_ZKEY_FILENAME,
  GNARK_VK_BIN_FILENAME,
  MANIFEST_FILENAME,
  PINNED_DRAND_NETWORKS,
  TRANSCRIPT_FILENAME,
  TRUSTED_PHASE1_PTAU_ALLOWLIST,
  VK_JSON_FILENAME,
  canonicalJsonString,
  encodeSnarkjsVkToGnarkBytes,
  parseParticipantsAllowlist,
  sha256FileHex,
  sha256Hex,
  terminateCurvePool,
  validatePublicRandomnessBeacon,
  validateSignedContributions,
  validateTranscriptChain,
} from './ceremony_phase2.mjs';

const KNOWN_DEV_ARTIFACT_SHA256S = new Set([
  // ShieldJoinSplitV2 deterministic dev build artifacts
  'b1bdf22a098afc2291734a2111a6ff1bcf51316200471f006a0daae3486987fc', // shield_joinsplit_v2_final.zkey
  '8632551aa30d00b7e708fdd2b5ab74cb9bd112233abb0d581a23d8d37533c2ee', // shield_joinsplit_v2.vk.bin
  '207c771826b3cbefc28a9a0e50c70515823075dbb5945d005412dff96f99b70d', // shield_joinsplit_v2_vk.json
  // V1 deterministic dev build artifacts
  '010c2027dac6909a1dcad11e478f83a9badb77e406f0f2c10d2ccd8daaa59bbf', // create_session_v1_final.zkey
  '886e938577a073d620fc4ad5cc9ee0784d48d1dca0c441ea4481ddccddae7bf1', // deposit_session_v1_final.zkey
  'ba656142e8e2438eb4c762cce7eab74c32efb497776f6398a61409cf3ed6bf8a', // merge_split_v1_final.zkey
  'be9245ece411d01978eb1afadeac3040c315d96f273ffd302cfdec47fc10a0ae', // withdraw_v1_final.zkey
  '161a95ae667b704bded7a83ab9fa21c159ba3ba117953056255b94f5c4c5be42', // create_session_v1.vk.bin
  '4313dfeafca9b1555ea4e59277e7f5f4e7af830b517c24a6b4ee066a346bdc8b', // deposit_session_v1.vk.bin
  '9e1a71a56f4aad28169285b1519031eef7e6ffff813ee9e7a68d62b8e5bc3ce1', // merge_split_v1.vk.bin
  '898cdf6a6598c8aaa7219d6f7a5f206eb86458b94c2a3cb88a7e1f2f13edbc34', // withdraw_v1.vk.bin
]);

export async function verifyCeremony({
  dir,
  r1csPath,
  ptauPath,
  artifactsDir,
  participantsAllowlistPath,
  participantsAllowlist,
  minContributions = DEFAULT_MIN_CEREMONY_CONTRIBUTIONS,
  allowUntrustedDevPtau = false,
  allowAdhocParticipants = false,
  trustedPtauAllowlist = TRUSTED_PHASE1_PTAU_ALLOWLIST,
  trustedDrandNetworks = PINNED_DRAND_NETWORKS,
}) {
  if (!dir) {
    throw new Error('--dir <ceremony-dir> is required');
  }
  const minContribsNum = Number(minContributions);
  if (!Number.isSafeInteger(minContribsNum) || minContribsNum < 1) {
    throw new Error(`--min-contributions must be a positive integer, got ${minContributions}`);
  }
  const isDevRelaxed = allowUntrustedDevPtau === true || allowAdhocParticipants === true;
  if (!isDevRelaxed && minContribsNum < DEFAULT_MIN_CEREMONY_CONTRIBUTIONS) {
    throw new Error(
      `Production ceremony verification requires --min-contributions >= ${DEFAULT_MIN_CEREMONY_CONTRIBUTIONS}, got ${minContribsNum}`,
    );
  }

  const resolvedDir = path.resolve(dir);
  const transcriptPath = path.join(resolvedDir, TRANSCRIPT_FILENAME);
  if (!fs.existsSync(transcriptPath)) {
    throw new Error(`Missing ${TRANSCRIPT_FILENAME} in ${resolvedDir}`);
  }

  const transcript = JSON.parse(fs.readFileSync(transcriptPath, 'utf8'));
  validateTranscriptChain(transcript);
  if (!transcript.finalized) {
    throw new Error('Ceremony transcript is not finalized');
  }

  const resolvedArtifactsDir = artifactsDir
    ? path.resolve(artifactsDir)
    : transcript.artifactsDir
      ? path.resolve(transcript.artifactsDir)
      : resolvedDir;

  const resolvedR1cs = path.resolve(r1csPath || transcript.r1csPath);
  const resolvedPtau = path.resolve(ptauPath || transcript.ptauPath);
  if (!fs.existsSync(resolvedR1cs)) {
    throw new Error(`R1CS file not found: ${resolvedR1cs}`);
  }
  if (!fs.existsSync(resolvedPtau)) {
    throw new Error(`PTAU file not found: ${resolvedPtau}`);
  }

  // 1. Verify R1CS & PTAU SHA-256 match transcript AND check TRUSTED_PHASE1_PTAU_ALLOWLIST
  const actualR1csSha = sha256FileHex(resolvedR1cs);
  if (actualR1csSha !== transcript.r1csSha256) {
    throw new Error(`R1CS SHA-256 mismatch: got ${actualR1csSha}, transcript recorded ${transcript.r1csSha256}`);
  }
  const actualPtauSha = sha256FileHex(resolvedPtau);
  if (actualPtauSha !== transcript.ptauSha256) {
    throw new Error(`PTAU SHA-256 mismatch: got ${actualPtauSha}, transcript recorded ${transcript.ptauSha256}`);
  }
  const isTrustedPtau = trustedPtauAllowlist.has(actualPtauSha);
  if (!isTrustedPtau && allowUntrustedDevPtau !== true) {
    throw new Error(
      `Untrusted Phase-1 Powers-of-Tau (.ptau) SHA-256 ${actualPtauSha} is not in TRUSTED_PHASE1_PTAU_ALLOWLIST`,
    );
  }

  // 2. Verify pre-registered participant public-key allowlist (required for production verification!)
  const allowlistInput = participantsAllowlist ?? participantsAllowlistPath;
  let verifiedAllowlist = null;
  let verifiedAllowlistSha256 = null;
  if (allowlistInput !== undefined && allowlistInput !== '') {
    const parsed = parseParticipantsAllowlist(allowlistInput, minContribsNum);
    if (
      transcript.participantsAllowlistSha256 &&
      transcript.participantsAllowlistSha256 !== parsed.sha256
    ) {
      throw new Error(
        `Participants allowlist SHA-256 (${parsed.sha256}) does not match transcript participantsAllowlistSha256 (${transcript.participantsAllowlistSha256})`,
      );
    }
    verifiedAllowlist = parsed.participants;
    verifiedAllowlistSha256 = parsed.sha256;
  } else if (allowAdhocParticipants !== true) {
    throw new Error(
      'Production ceremony verification requires --participants-allowlist <path.json> (pass --allow-adhoc-participants only for non-production dev ceremonies)',
    );
  }

  if (transcript.adhocParticipants === true && allowAdhocParticipants !== true) {
    throw new Error(
      'Ceremony transcript was initialized with --allow-adhoc-participants; pass --allow-adhoc-participants to verify non-production ceremony',
    );
  }

  // 3. Verify every zkey referenced in transcript entries exists and matches SHA-256
  for (const entry of transcript.entries) {
    const baseDir = entry.kind === 'finalize' ? resolvedArtifactsDir : resolvedDir;
    const zkeyPath = path.join(baseDir, entry.outputZkeyFile);
    if (!fs.existsSync(zkeyPath)) {
      throw new Error(`Transcript entry #${entry.index} output zkey missing: ${zkeyPath}`);
    }
    const actualSha = sha256FileHex(zkeyPath);
    if (actualSha !== entry.outputZkeySha256) {
      throw new Error(
        `Transcript entry #${entry.index} (${entry.outputZkeyFile}) SHA-256 mismatch: got ${actualSha}, expected ${entry.outputZkeySha256}`,
      );
    }
  }

  // 4. Verify >= minContributions distinct cryptographically signed & allowlisted contributions
  const contribEntries = transcript.entries.filter((e) => e.kind === 'contribute');
  validateSignedContributions(contribEntries, minContribsNum, {
    circuitName: transcript.circuitName,
    r1csSha256: transcript.r1csSha256,
    participantsAllowlist: verifiedAllowlist,
  });

  // 5. Cryptographically verify external public randomness beacon & strict post-contribution ordering
  const finalizeEntry = transcript.entries[transcript.entries.length - 1];
  if (!finalizeEntry || finalizeEntry.kind !== 'finalize') {
    throw new Error('Final transcript entry must be of kind "finalize"');
  }
  const lastContrib = contribEntries[contribEntries.length - 1];
  const lastContribTimestamp = lastContrib.contributedAt ?? lastContrib.timestamp;

  const anyInsecureCliSecrets = contribEntries.some((c) => c.used_insecure_cli_secrets === true);
  const isDevBeaconAllowed = isDevRelaxed || anyInsecureCliSecrets || transcript.untrustedDevPtau === true || transcript.adhocParticipants === true;

  const verifiedBeacon = validatePublicRandomnessBeacon({
    beaconSource: finalizeEntry.beaconSource,
    beaconHex: finalizeEntry.beaconHex,
    beaconRound: finalizeEntry.drandRound,
    beaconSignature: finalizeEntry.drandSignature,
    beaconPreviousSignature: finalizeEntry.drandPreviousSignature,
    beaconChainHash: finalizeEntry.drandChainHash,
    beaconDrandPubkey: finalizeEntry.customDrandPubkey,
    beaconGenesisTimeSec: finalizeEntry.drandGenesisTimeSec,
    beaconPeriodSec: finalizeEntry.drandPeriodSec,
    beaconBlockHeight: finalizeEntry.bitcoinBlockHeight,
    beaconHeaderHex: finalizeEntry.bitcoinHeaderHex,
    lastContributionTimestamp: lastContribTimestamp,
    allowDevCustomBeacon: isDevBeaconAllowed,
    trustedDrandNetworks,
  });
  if (verifiedBeacon.beaconHex !== finalizeEntry.beaconHex) {
    throw new Error('Finalized beaconHex does not match verified public randomness beacon');
  }

  // 6. Verify ceremony_manifest.json
  const manifestPath = path.join(resolvedArtifactsDir, MANIFEST_FILENAME);
  if (!fs.existsSync(manifestPath)) {
    throw new Error(`Missing ${MANIFEST_FILENAME} at ${manifestPath}`);
  }
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  if (manifest.schema !== 'trueopen.shield.ceremony_manifest.v1') {
    throw new Error(`Unexpected manifest schema: ${JSON.stringify(manifest.schema)}`);
  }

  const expectedProductionReady =
    isTrustedPtau &&
    transcript.untrustedDevPtau !== true &&
    verifiedAllowlist !== null &&
    transcript.adhocParticipants !== true &&
    allowAdhocParticipants !== true &&
    !anyInsecureCliSecrets &&
    verifiedBeacon.source === 'drand' &&
    !verifiedBeacon.usedCustomDevBeacon &&
    contribEntries.length >= DEFAULT_MIN_CEREMONY_CONTRIBUTIONS;

  if (expectedProductionReady) {
    if (manifest.production_ready !== true || manifest.isDevArtifact !== false) {
      throw new Error(
        `Trusted production ceremony manifest must have production_ready === true and isDevArtifact === false (got production_ready=${String(manifest.production_ready)}, isDevArtifact=${String(manifest.isDevArtifact)})`,
      );
    }
    if (
      manifest.participants_allowlist_sha256 !== verifiedAllowlistSha256 ||
      transcript.participantsAllowlistSha256 !== verifiedAllowlistSha256
    ) {
      throw new Error(
        `Manifest participants_allowlist_sha256 (${manifest.participants_allowlist_sha256}) does not match verified allowlist (${verifiedAllowlistSha256})`,
      );
    }
  } else {
    if (manifest.production_ready !== false) {
      throw new Error(
        `Non-production ceremony (untrusted ptau, ad-hoc participants, or custom dev beacon) MUST mark manifest production_ready === false (got ${String(manifest.production_ready)})`,
      );
    }
  }

  if (
    manifest.contributorCount !== contribEntries.length ||
    !Array.isArray(manifest.contributors) ||
    manifest.contributors.length !== contribEntries.length
  ) {
    throw new Error(
      `Manifest contributorCount (${manifest.contributorCount}) mismatch with transcript (${contribEntries.length})`,
    );
  }
  for (let i = 0; i < contribEntries.length; i++) {
    const tc = contribEntries[i];
    const mc = manifest.contributors[i];
    if (
      mc.participantId !== tc.participantId ||
      mc.participantPubkey !== tc.participantPubkey ||
      mc.participantSignature !== tc.participantSignature ||
      mc.outputZkeySha256 !== tc.outputZkeySha256
    ) {
      throw new Error(`Manifest contributor #${i + 1} metadata diverges from signed transcript entry`);
    }
  }
  if (
    manifest.beacon?.source !== verifiedBeacon.source ||
    manifest.beacon?.beaconHex !== verifiedBeacon.beaconHex
  ) {
    throw new Error('Manifest beacon metadata diverges from verified finalize transcript entry');
  }

  if (manifest.headTranscriptHash !== transcript.headTranscriptHash) {
    throw new Error(
      `Manifest headTranscriptHash (${manifest.headTranscriptHash}) != transcript headTranscriptHash (${transcript.headTranscriptHash})`,
    );
  }
  const actualTranscriptSha = sha256FileHex(transcriptPath);
  if (manifest.transcriptSha256 !== actualTranscriptSha) {
    throw new Error(
      `Manifest transcriptSha256 (${manifest.transcriptSha256}) != actual transcript SHA-256 (${actualTranscriptSha})`,
    );
  }

  const finalZkeyPath = path.join(resolvedArtifactsDir, FINAL_ZKEY_FILENAME);
  const vkJsonPath = path.join(resolvedArtifactsDir, VK_JSON_FILENAME);
  const vkBinPath = path.join(resolvedArtifactsDir, GNARK_VK_BIN_FILENAME);
  for (const p of [finalZkeyPath, vkJsonPath, vkBinPath]) {
    if (!fs.existsSync(p)) {
      throw new Error(`Expected finalized artifact missing: ${p}`);
    }
  }

  const finalZkeySha = sha256FileHex(finalZkeyPath);
  const vkJsonSha = sha256FileHex(vkJsonPath);
  const vkBinSha = sha256FileHex(vkBinPath);

  if (
    KNOWN_DEV_ARTIFACT_SHA256S.has(finalZkeySha) ||
    KNOWN_DEV_ARTIFACT_SHA256S.has(vkJsonSha) ||
    KNOWN_DEV_ARTIFACT_SHA256S.has(vkBinSha)
  ) {
    throw new Error('Final ceremony artifacts match a known repository deterministic dev artifact!');
  }

  if (manifest.artifacts?.finalZkeySha256 !== finalZkeySha) {
    throw new Error(
      `Final zkey SHA-256 mismatch: disk=${finalZkeySha}, manifest=${manifest.artifacts?.finalZkeySha256}`,
    );
  }
  if (manifest.artifacts?.verificationKeyJsonSha256 !== vkJsonSha) {
    throw new Error(
      `verification_key.json SHA-256 mismatch: disk=${vkJsonSha}, manifest=${manifest.artifacts?.verificationKeyJsonSha256}`,
    );
  }
  if (manifest.artifacts?.gnarkVkBinSha256 !== vkBinSha) {
    throw new Error(
      `gnark vk.bin SHA-256 mismatch: disk=${vkBinSha}, manifest=${manifest.artifacts?.gnarkVkBinSha256}`,
    );
  }

  // 7. Cryptographically verify Phase-2 MPC chain & beacon against R1CS + PTAU
  const snarkjs = await import('snarkjs');
  const zkeyValid = await snarkjs.zKey.verifyFromR1cs(resolvedR1cs, resolvedPtau, finalZkeyPath);
  if (zkeyValid !== true) {
    throw new Error('snarkjs.zKey.verifyFromR1cs failed: final .zkey is invalid against .r1cs and .ptau');
  }

  // 8. Re-export verification_key.json & gnark .vk.bin and compare deterministic digests
  const reExportedVkJson = await snarkjs.zKey.exportVerificationKey(finalZkeyPath);
  const diskVkJson = JSON.parse(fs.readFileSync(vkJsonPath, 'utf8'));
  if (canonicalJsonString(reExportedVkJson) !== canonicalJsonString(diskVkJson)) {
    throw new Error('verification_key.json content does not match verification key exported from final .zkey');
  }

  const reEncodedGnark = encodeSnarkjsVkToGnarkBytes(reExportedVkJson);
  const reEncodedVkBinSha = sha256Hex(reEncodedGnark.verifyingKey);
  if (reEncodedVkBinSha !== vkBinSha) {
    throw new Error(
      `gnark vk.bin deterministic digest mismatch: re-encoded=${reEncodedVkBinSha}, on-disk=${vkBinSha}`,
    );
  }
  const diskVkBin = fs.readFileSync(vkBinPath);
  if (
    diskVkBin.length !== reEncodedGnark.verifyingKey.length ||
    !diskVkBin.equals(Buffer.from(reEncodedGnark.verifyingKey))
  ) {
    throw new Error('gnark vk.bin bytes do not match canonical gnark BN254 serialization');
  }

  return {
    ok: true,
    productionReady: manifest.production_ready === true,
    circuitName: manifest.circuitName,
    contributorCount: manifest.contributorCount,
    participantsAllowlistSha256: manifest.participants_allowlist_sha256 ?? null,
    finalZkeySha256: finalZkeySha,
    verificationKeyJsonSha256: vkJsonSha,
    gnarkVkBinSha256: vkBinSha,
    headTranscriptHash: transcript.headTranscriptHash,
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

async function runCli() {
  const flags = parseCliFlags(process.argv.slice(2));
  if (flags.help || flags.h || !flags.dir) {
    console.error(
      'Usage: node verify_ceremony.mjs --dir <ceremony-dir> --participants-allowlist <path.json> [--r1cs <path>] [--ptau <path>] [--artifacts-dir <dir>] [--min-contributions <n>] [--allow-untrusted-dev-ptau] [--allow-adhoc-participants]',
    );
    process.exit(flags.help || flags.h ? 0 : 1);
  }
  try {
    const res = await verifyCeremony({
      dir: flags.dir,
      r1csPath: typeof flags.r1cs === 'string' ? flags.r1cs : undefined,
      ptauPath: typeof flags.ptau === 'string' ? flags.ptau : undefined,
      artifactsDir: typeof flags['artifacts-dir'] === 'string' ? flags['artifacts-dir'] : undefined,
      participantsAllowlistPath:
        typeof flags['participants-allowlist'] === 'string' ? flags['participants-allowlist'] : undefined,
      minContributions: flags['min-contributions'] ?? DEFAULT_MIN_CEREMONY_CONTRIBUTIONS,
      allowUntrustedDevPtau: flags['allow-untrusted-dev-ptau'] === true,
      allowAdhocParticipants: flags['allow-adhoc-participants'] === true,
    });
    console.log(
      `[verify_ceremony] VERIFIED production_ready=${res.productionReady} circuit=${res.circuitName} contributors=${res.contributorCount} allowlist_sha256=${res.participantsAllowlistSha256 ?? 'adhoc-dev'} gnark_vk_sha256=${res.gnarkVkBinSha256} transcript_head=${res.headTranscriptHash}`,
    );
  } finally {
    await terminateCurvePool();
  }
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  runCli().catch((err) => {
    console.error(`[verify_ceremony] FAILED: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  });
}
