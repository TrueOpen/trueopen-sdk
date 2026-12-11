import { execFileSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { bls12_381 } from '@noble/curves/bls12-381';
import { describe, expect, it } from 'vitest';
import { sha256 } from '../../src/codec/hash';
import { TrueOpenError } from '../../src/errors/errors';
import {
  KNOWN_DEV_SHIELD_ARTIFACT_SHA256S,
  SHIELD_DEV_ARTIFACT_FORBIDDEN,
  assertProductionShieldArtifact,
  encodeSnarkjsVkToGnarkBytes,
  isAllowedDevShieldChainId,
  isKnownDevShieldArtifactSha256,
  isMainnetShieldChainId,
  proveShieldFast,
} from '../../src/shield/index';
import type { SnarkjsVerifyingKey } from '../../src/shield/index';
import { toHex } from '../../src/util/bytes';

/**
 * Compact 10-constraint BN254 Circom v2.2.3 R1CS fixture (`pubA`, `pubB`, `out` => 3 public inputs)
 * so full multi-party Phase-2 ceremony (`init` -> 2 independent signed contributions -> `beacon` + `finalize`
 * -> `verify_ceremony.mjs`) runs 100% offline in <4s and cleans up all temporary files.
 */
const MINI_10_CONSTRAINT_R1CS_B64 =
  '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';

const REPO_ROOT = resolve(__dirname, '../..');
const CEREMONY_SCRIPT = resolve(REPO_ROOT, 'circuits/shield/scripts/ceremony_phase2.mjs');
const VERIFY_SCRIPT = resolve(REPO_ROOT, 'circuits/shield/scripts/verify_ceremony.mjs');

// Authentic League of Entropy Quicknet round 1000 BLS12-381 signature vector:
const QUICKNET_ROUND_1000 = 1000;
const QUICKNET_ROUND_1000_SIG_HEX =
  'b44679b9a59af2ec876b1a6b1ad52ea9b1615fc3982b19576350f93447cb1125e342b73a8dd2bacbe47e4b6b63ed5e39';

// Authentic Bitcoin Mainnet Block #1 80-byte raw block header (nTime = 1231469665, nBits = 0x1d00ffff):
const BITCOIN_BLOCK_1_HEADER_HEX =
  '010000006fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000982051fd1e4ba744bbbe680e1fee14677ba1a3c3540bf7b1cdb606e857233e0e61bc6649ffff001d01e36299';
const BITCOIN_BLOCK_1_HASH_HEX = '00000000839a8e6886ab5951d76f411475428afc90947ee320161bbf18eb6048';

function generateValidSecp256k1KeyBytes(): Buffer {
  const buf = randomBytes(32);
  buf[0] = (buf[0]! & 0x7f) | 0x01;
  return buf;
}

function signQuicknetDrandRound(round: number, blsPrivKey: Uint8Array): {
  readonly pubkeyHex: string;
  readonly signatureHex: string;
  readonly randomnessHex: string;
} {
  const dst = 'BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_';
  const pubkeyBytes = bls12_381.shortSignatures.getPublicKey(blsPrivKey).toRawBytes(true);
  const roundBuf = Buffer.alloc(8);
  roundBuf.writeBigUInt64BE(BigInt(round));
  const msgDigest = createHash('sha256').update(roundBuf).digest();
  const hm = bls12_381.shortSignatures.hash(msgDigest, dst);
  const sigBytes = bls12_381.shortSignatures.sign(hm, blsPrivKey).toRawBytes(true);
  const signatureHex = Buffer.from(sigBytes).toString('hex');
  const randomnessHex = createHash('sha256').update(sigBytes).digest('hex');
  return {
    pubkeyHex: Buffer.from(pubkeyBytes).toString('hex'),
    signatureHex,
    randomnessHex,
  };
}

describe('Production Phase-2 Groth16 Trusted Setup Ceremony & Strict Dev-Artifact Allowlist Guard', () => {
  it('[D/S-1] cryptographically verifies official League of Entropy Quicknet BLS12-381 beacons, 80-byte Bitcoin PoW headers, and strict post-contribution timestamp ordering', async () => {
    const ceremonyMod = (await import(pathToFileURL(CEREMONY_SCRIPT).href)) as {
      DRAND_QUICKNET_CHAIN_HASH: string;
      PINNED_DRAND_NETWORKS: Map<string, unknown>;
      TRUSTED_PHASE1_PTAU_ALLOWLIST: Map<string, string>;
      validatePublicRandomnessBeacon: (opts: Record<string, unknown>) => {
        source: string;
        beaconHex: string;
        beaconTimestampSec: number;
      };
    };

    expect(ceremonyMod.TRUSTED_PHASE1_PTAU_ALLOWLIST.size).toBe(1);
    expect(
      ceremonyMod.TRUSTED_PHASE1_PTAU_ALLOWLIST.has(
        'ed3622a7c79b0b49aadd134ebbc5b77df8c8c59bccebdfd0d9bf2c1a51561cf9',
      ),
    ).toBe(true);
    expect(ceremonyMod.PINNED_DRAND_NETWORKS.has(ceremonyMod.DRAND_QUICKNET_CHAIN_HASH)).toBe(true);

    // 1. Official League of Entropy Quicknet round 1000 (`round_time = 1692803367 + 999*3 = 1692806364`):
    const quicknetBeforeIso = new Date((1692806364 - 10) * 1000).toISOString();
    const verifiedQuicknet = ceremonyMod.validatePublicRandomnessBeacon({
      beaconSource: 'drand',
      beaconRound: QUICKNET_ROUND_1000,
      beaconSignature: QUICKNET_ROUND_1000_SIG_HEX,
      lastContributionTimestamp: quicknetBeforeIso,
    });
    expect(verifiedQuicknet.source).toBe('drand');
    expect(verifiedQuicknet.beaconTimestampSec).toBe(1692806364);
    expect(verifiedQuicknet.beaconHex).toBe(
      createHash('sha256').update(Buffer.from(QUICKNET_ROUND_1000_SIG_HEX, 'hex')).digest('hex'),
    );

    // Rejects forged / 1-bit flipped Quicknet BLS12-381 signature:
    const forgedSig =
      QUICKNET_ROUND_1000_SIG_HEX.slice(0, -1) + (QUICKNET_ROUND_1000_SIG_HEX.endsWith('9') ? '8' : '9');
    expect(() =>
      ceremonyMod.validatePublicRandomnessBeacon({
        beaconSource: 'drand',
        beaconRound: QUICKNET_ROUND_1000,
        beaconSignature: forgedSig,
        lastContributionTimestamp: quicknetBeforeIso,
      }),
    ).toThrow(/BLS12-381/i);

    // Rejects pre-computed Quicknet beacon whose round_time <= lastContributionTimestamp:
    const quicknetAfterIso = new Date(1692806364 * 1000).toISOString();
    expect(() =>
      ceremonyMod.validatePublicRandomnessBeacon({
        beaconSource: 'drand',
        beaconRound: QUICKNET_ROUND_1000,
        beaconSignature: QUICKNET_ROUND_1000_SIG_HEX,
        lastContributionTimestamp: quicknetAfterIso,
      }),
    ).toThrow(/strictly AFTER last contribution timestamp/i);

    // 2. [R3-SDK-04] Bitcoin 80-byte raw header PoW is forbidden for production ceremonies (allowDevCustomBeacon: false)
    // and allowed ONLY in non-production dev mode (where it always marks usedCustomDevBeacon: true -> production_ready: false):
    const btcBeforeIso = new Date((1231469665 - 60) * 1000).toISOString();
    expect(() =>
      ceremonyMod.validatePublicRandomnessBeacon({
        beaconSource: 'bitcoin-block',
        beaconBlockHeight: 1,
        beaconHeaderHex: BITCOIN_BLOCK_1_HEADER_HEX,
        beaconHex: BITCOIN_BLOCK_1_HASH_HEX,
        lastContributionTimestamp: btcBeforeIso,
      }),
    ).toThrow(/forbidden for production ceremonies/i);

    const verifiedBtc = ceremonyMod.validatePublicRandomnessBeacon({
      beaconSource: 'bitcoin-block',
      beaconBlockHeight: 1,
      beaconHeaderHex: BITCOIN_BLOCK_1_HEADER_HEX,
      beaconHex: BITCOIN_BLOCK_1_HASH_HEX,
      lastContributionTimestamp: btcBeforeIso,
      allowDevCustomBeacon: true,
    });
    expect(verifiedBtc.source).toBe('bitcoin-block');
    expect(verifiedBtc.beaconHex).toBe(BITCOIN_BLOCK_1_HASH_HEX);
    expect(verifiedBtc.beaconTimestampSec).toBe(1231469665);
    expect((verifiedBtc as { usedCustomDevBeacon?: boolean }).usedCustomDevBeacon).toBe(true);

    // Rejects Bitcoin beacon missing 80-byte header, tampered PoW nonce, or timestamp <= last contribution:
    expect(() =>
      ceremonyMod.validatePublicRandomnessBeacon({
        beaconSource: 'bitcoin-block',
        beaconBlockHeight: 1,
        beaconHex: BITCOIN_BLOCK_1_HASH_HEX,
        lastContributionTimestamp: btcBeforeIso,
        allowDevCustomBeacon: true,
      }),
    ).toThrow(/--beacon-header-hex/i);

    const badNonceHeader = BITCOIN_BLOCK_1_HEADER_HEX.slice(0, -2) + '00';
    expect(() =>
      ceremonyMod.validatePublicRandomnessBeacon({
        beaconSource: 'bitcoin-block',
        beaconBlockHeight: 1,
        beaconHeaderHex: badNonceHeader,
        lastContributionTimestamp: btcBeforeIso,
        allowDevCustomBeacon: true,
      }),
    ).toThrow(/Proof-of-Work verification FAILED/i);

    expect(() =>
      ceremonyMod.validatePublicRandomnessBeacon({
        beaconSource: 'bitcoin-block',
        beaconBlockHeight: 1,
        beaconHeaderHex: BITCOIN_BLOCK_1_HEADER_HEX,
        lastContributionTimestamp: new Date(1231469665 * 1000).toISOString(),
        allowDevCustomBeacon: true,
      }),
    ).toThrow(/strictly AFTER last contribution timestamp/i);
  });

  it(
    '[D/S-1 & D/S-8] verifies full production_ready: true ceremony (allowlisted ptau + 2 allowlisted participant keys + verified BLS12-381 drand beacon after last contribution) AND CLI negative guards (plaintext secret flags, 0644 files, unauthorized contributor, untrusted dev ptau)',
    async () => {
      const tmpDir = mkdtempSync(join(tmpdir(), 'trueopen-ceremony-r2-'));
      const ceremonyMod = (await import(pathToFileURL(CEREMONY_SCRIPT).href)) as {
        DRAND_QUICKNET_CHAIN_HASH: string;
        ceremonyInit: (opts: Record<string, unknown>) => Promise<{ transcript: Record<string, unknown> }>;
        ceremonyContribute: (opts: Record<string, unknown>) => Promise<Record<string, unknown>>;
        ceremonyFinalize: (opts: Record<string, unknown>) => Promise<{
          manifestPath: string;
          vkJsonPath: string;
          vkBinPath: string;
          manifest: Record<string, unknown>;
        }>;
        deriveParticipantPublicKeyHex: (scheme: string, keyBytes: Uint8Array) => string;
        sha256FileHex: (p: string) => string;
        terminateCurvePool: () => Promise<void>;
      };
      const verifyMod = (await import(pathToFileURL(VERIFY_SCRIPT).href)) as {
        verifyCeremony: (opts: Record<string, unknown>) => Promise<{
          ok: boolean;
          productionReady: boolean;
          contributorCount: number;
          participantsAllowlistSha256: string | null;
        }>;
      };

      try {
        const r1csPath = join(tmpDir, 'mini_joinsplit.r1cs');
        writeFileSync(r1csPath, Buffer.from(MINI_10_CONSTRAINT_R1CS_B64, 'base64'));

        const ptauPath = join(tmpDir, 'pot5_final.ptau');
        const makePtauScript = `
          import * as snarkjs from 'snarkjs';
          const curve = await snarkjs.curves.getCurveFromName('bn128');
          const p0 = ${JSON.stringify(join(tmpDir, 'pot5_0.ptau'))};
          const p1 = ${JSON.stringify(join(tmpDir, 'pot5_1.ptau'))};
          const pf = ${JSON.stringify(ptauPath)};
          await snarkjs.powersOfTau.newAccumulator(curve, 5, p0);
          await snarkjs.powersOfTau.contribute(p0, p1, 'test-ptau', 'test-phase1-ptau-entropy');
          await snarkjs.powersOfTau.preparePhase2(p1, pf);
          await curve.terminate();
        `;
        execFileSync(process.execPath, ['--input-type=module', '-e', makePtauScript], {
          cwd: resolve(REPO_ROOT, 'circuits/shield'),
          stdio: 'pipe',
        });
        const pot5Sha256 = ceremonyMod.sha256FileHex(ptauPath);

        // Dynamically generate participant keys + 0600 secret files (zero hardcoded keys!)
        const alicePriv = randomBytes(32);
        const bobPriv = generateValidSecp256k1KeyBytes();
        const malloryPriv = randomBytes(32);

        const alicePubHex = ceremonyMod.deriveParticipantPublicKeyHex('ed25519', alicePriv);
        const bobPubHex = ceremonyMod.deriveParticipantPublicKeyHex('secp256k1', bobPriv);

        const aliceKeyFile = join(tmpDir, 'alice.key');
        const bobKeyFile = join(tmpDir, 'bob.key');
        const malloryKeyFile = join(tmpDir, 'mallory.key');
        const insecure644KeyFile = join(tmpDir, 'insecure644.key');
        const aliceEntropyFile = join(tmpDir, 'alice.entropy');
        const bobEntropyFile = join(tmpDir, 'bob.entropy');

        writeFileSync(aliceKeyFile, alicePriv.toString('hex'), { mode: 0o600 });
        writeFileSync(bobKeyFile, bobPriv.toString('hex'), { mode: 0o600 });
        writeFileSync(malloryKeyFile, malloryPriv.toString('hex'), { mode: 0o600 });
        writeFileSync(insecure644KeyFile, alicePriv.toString('hex'), { mode: 0o644 });
        chmodSync(insecure644KeyFile, 0o644);
        writeFileSync(aliceEntropyFile, randomBytes(32).toString('hex'), { mode: 0o600 });
        writeFileSync(bobEntropyFile, randomBytes(32).toString('hex'), { mode: 0o600 });

        const allowlistPath = join(tmpDir, 'participants_allowlist.json');
        writeFileSync(
          allowlistPath,
          JSON.stringify(
            [
              {
                participant_id: 'alice-ed25519',
                name: 'Contributor-Alice',
                scheme: 'ed25519',
                pubkey_hex: alicePubHex,
              },
              {
                participant_id: 'bob-secp256k1',
                name: 'Contributor-Bob',
                scheme: 'secp256k1',
                pubkey_hex: bobPubHex,
              },
            ],
            null,
            2,
          ),
        );

        // =========================================================================
        // Part A: Full `production_ready: true` Ceremony Positive + Negative Path
        // Uses PINNED League of Entropy Quicknet round 1000 BLS12-381 signature (no injected drand key!),
        // plus R3-SDK-04 (bitcoin-block rejected for production), R3-SDK-05 (signed contributed_at
        // prevents backdating), and D/S-8 residual (used_insecure_cli_secrets forces production_ready: false).
        // =========================================================================
        const prodDir = join(tmpDir, 'prod_ceremony');
        const prodArtifactsDir = join(tmpDir, 'prod_artifacts');
        const insecureDir = join(tmpDir, 'insecure_cli_ceremony');
        const insecureArtifactsDir = join(tmpDir, 'insecure_cli_artifacts');

        const drandBlsPriv = bls12_381.utils.randomPrivateKey();
        const quicknetRound1000RandomnessHex = createHash('sha256')
          .update(Buffer.from(QUICKNET_ROUND_1000_SIG_HEX, 'hex'))
          .digest('hex');

        const prodCeremonyRunnerPath = join(tmpDir, 'run_prod_ceremony.mjs');
        writeFileSync(
          prodCeremonyRunnerPath,
          `
          import assert from 'node:assert/strict';
          import fs from 'node:fs';
          import path from 'node:path';
          import {
            ceremonyInit,
            ceremonyContribute,
            ceremonyFinalize,
            computeTranscriptEntryHash,
            terminateCurvePool,
          } from ${JSON.stringify(pathToFileURL(CEREMONY_SCRIPT).href)};
          import { verifyCeremony } from ${JSON.stringify(pathToFileURL(VERIFY_SCRIPT).href)};

          const injectedTrustedPtau = new Map([[${JSON.stringify(pot5Sha256)}, 'test-allowlisted-pot5']]);

          try {
            await ceremonyInit({
              r1csPath: ${JSON.stringify(r1csPath)},
              ptauPath: ${JSON.stringify(ptauPath)},
              outDir: ${JSON.stringify(prodDir)},
              participantsAllowlistPath: ${JSON.stringify(allowlistPath)},
              trustedPtauAllowlist: injectedTrustedPtau,
            });

            // 1. Negative [D/S-8]: 0644 world-readable key file MUST be rejected!
            await assert.rejects(
              () =>
                ceremonyContribute({
                  dir: ${JSON.stringify(prodDir)},
                  name: 'Contributor-Alice',
                  participantId: 'alice-ed25519',
                  signatureScheme: 'ed25519',
                  signingKeyFile: ${JSON.stringify(insecure644KeyFile)},
                  entropyFile: ${JSON.stringify(aliceEntropyFile)},
                }),
              /insecure permissions/i,
            );

            // 2. Negative [D/S-8]: Plaintext CLI --signing-key without --allow-insecure-cli-secrets MUST be rejected!
            await assert.rejects(
              () =>
                ceremonyContribute({
                  dir: ${JSON.stringify(prodDir)},
                  name: 'Contributor-Alice',
                  participantId: 'alice-ed25519',
                  signatureScheme: 'ed25519',
                  signingKey: ${JSON.stringify(alicePriv.toString('hex'))},
                  entropyFile: ${JSON.stringify(aliceEntropyFile)},
                }),
              /Plaintext --signing-key on the command line is forbidden/i,
            );

            // 3. Negative [D/S-1]: Unauthorized participant (Mallory) not in participants_allowlist.json MUST be rejected!
            await assert.rejects(
              () =>
                ceremonyContribute({
                  dir: ${JSON.stringify(prodDir)},
                  name: 'Contributor-Mallory',
                  participantId: 'mallory-ed25519',
                  signatureScheme: 'ed25519',
                  signingKeyFile: ${JSON.stringify(malloryKeyFile)},
                  entropyFile: ${JSON.stringify(aliceEntropyFile)},
                }),
              /NOT authorized by this ceremony's pinned participants allowlist/i,
            );

            // 4. Positive Contribution #1 (Alice, Ed25519, contributedAt = 1692806100 < Quicknet round 1000 @ 1692806364)
            await ceremonyContribute({
              dir: ${JSON.stringify(prodDir)},
              name: 'Contributor-Alice',
              participantId: 'alice-ed25519',
              signatureScheme: 'ed25519',
              signingKeyFile: ${JSON.stringify(aliceKeyFile)},
              entropyFile: ${JSON.stringify(aliceEntropyFile)},
              contributedAt: new Date(1692806100 * 1000).toISOString(),
            });

            // 5. Negative [D/S-1]: Missing required allowlisted participant #2 (Bob) MUST fail finalize!
            await assert.rejects(
              () =>
                ceremonyFinalize({
                  dir: ${JSON.stringify(prodDir)},
                  participantsAllowlistPath: ${JSON.stringify(allowlistPath)},
                  minContributions: 1,
                  beaconSource: 'drand',
                  beaconRound: ${QUICKNET_ROUND_1000},
                  beaconSignature: ${JSON.stringify(QUICKNET_ROUND_1000_SIG_HEX)},
                  outArtifactsDir: ${JSON.stringify(prodArtifactsDir)},
                  trustedPtauAllowlist: injectedTrustedPtau,
                }),
              /Required allowlisted participant/i,
            );

            // 6. Positive Contribution #2 (Bob, secp256k1, contributedAt = 1692806200 < Quicknet round 1000 @ 1692806364)
            await ceremonyContribute({
              dir: ${JSON.stringify(prodDir)},
              name: 'Contributor-Bob',
              participantId: 'bob-secp256k1',
              signatureScheme: 'secp256k1',
              signingKeyFile: ${JSON.stringify(bobKeyFile)},
              entropyFile: ${JSON.stringify(bobEntropyFile)},
              contributedAt: new Date(1692806200 * 1000).toISOString(),
            });

            // 7. Negative [R3-SDK-04]: bitcoin-block beacon MUST be rejected for production ceremonies!
            await assert.rejects(
              () =>
                ceremonyFinalize({
                  dir: ${JSON.stringify(prodDir)},
                  participantsAllowlistPath: ${JSON.stringify(allowlistPath)},
                  beaconSource: 'bitcoin-block',
                  beaconBlockHeight: 1,
                  beaconHeaderHex: ${JSON.stringify(BITCOIN_BLOCK_1_HEADER_HEX)},
                  outArtifactsDir: ${JSON.stringify(prodArtifactsDir)},
                  trustedPtauAllowlist: injectedTrustedPtau,
                }),
              /forbidden for production ceremonies/i,
            );

            // 8. Positive Finalize against PINNED League of Entropy Quicknet round 1000 -> production_ready: true!
            const prodFinal = await ceremonyFinalize({
              dir: ${JSON.stringify(prodDir)},
              participantsAllowlistPath: ${JSON.stringify(allowlistPath)},
              beaconSource: 'drand',
              beaconRound: ${QUICKNET_ROUND_1000},
              beaconSignature: ${JSON.stringify(QUICKNET_ROUND_1000_SIG_HEX)},
              beaconHex: ${JSON.stringify(quicknetRound1000RandomnessHex)},
              beaconIter: 10,
              outArtifactsDir: ${JSON.stringify(prodArtifactsDir)},
              trustedPtauAllowlist: injectedTrustedPtau,
            });
            assert.equal(prodFinal.manifest.production_ready, true);
            assert.equal(prodFinal.manifest.isDevArtifact, false);

            // 9. Positive independent verifyCeremony against PINNED Quicknet public key -> productionReady: true!
            const verifiedProd = await verifyCeremony({
              dir: ${JSON.stringify(prodDir)},
              artifactsDir: ${JSON.stringify(prodArtifactsDir)},
              participantsAllowlistPath: ${JSON.stringify(allowlistPath)},
              trustedPtauAllowlist: injectedTrustedPtau,
            });
            assert.equal(verifiedProd.ok, true);
            assert.equal(verifiedProd.productionReady, true);
            assert.equal(verifiedProd.contributorCount, 2);

            // 10. Negative [R3-SDK-05]: Backdating contributedAt in transcript (even after recomputing transcript hash chain!)
            // MUST invalidate Bob's cryptographic signature!
            const tPath = path.join(${JSON.stringify(prodDir)}, 'ceremony_transcript.json');
            const origTranscriptRaw = fs.readFileSync(tPath, 'utf8');
            try {
              const tampered = JSON.parse(origTranscriptRaw);
              const bobEntry = tampered.entries[2];
              bobEntry.contributedAt = new Date(1692806150 * 1000).toISOString();
              bobEntry.timestamp = bobEntry.contributedAt;
              delete bobEntry.entryHash;
              bobEntry.entryHash = computeTranscriptEntryHash(bobEntry);
              const finEntry = tampered.entries[3];
              finEntry.prevTranscriptHash = bobEntry.entryHash;
              delete finEntry.entryHash;
              finEntry.entryHash = computeTranscriptEntryHash(finEntry);
              tampered.headTranscriptHash = finEntry.entryHash;
              fs.writeFileSync(tPath, JSON.stringify(tampered, null, 2) + '\\n');

              await assert.rejects(
                () =>
                  verifyCeremony({
                    dir: ${JSON.stringify(prodDir)},
                    artifactsDir: ${JSON.stringify(prodArtifactsDir)},
                    participantsAllowlistPath: ${JSON.stringify(allowlistPath)},
                    trustedPtauAllowlist: injectedTrustedPtau,
                  }),
                /Cryptographic signature verification failed/i,
              );
            } finally {
              fs.writeFileSync(tPath, origTranscriptRaw);
            }

            // 11. Negative: verifyCeremony without --participants-allowlist MUST fail production verification!
            await assert.rejects(
              () =>
                verifyCeremony({
                  dir: ${JSON.stringify(prodDir)},
                  artifactsDir: ${JSON.stringify(prodArtifactsDir)},
                  trustedPtauAllowlist: injectedTrustedPtau,
                }),
              /--participants-allowlist/i,
            );
          } finally {
            await terminateCurvePool();
          }
          process.exit(0);
          `,
        );

        execFileSync(process.execPath, [prodCeremonyRunnerPath], {
          cwd: REPO_ROOT,
          stdio: 'pipe',
        });

        // 12. Negative [D/S-8 residual]: Using allowInsecureCliSecrets records used_insecure_cli_secrets: true
        // and forces production_ready: false even when ptau, allowlist, and pinned drand beacon are all production!
        const insecureCeremonyRunnerPath = join(tmpDir, 'run_insecure_ceremony.mjs');
        writeFileSync(
          insecureCeremonyRunnerPath,
          `
          import assert from 'node:assert/strict';
          import {
            ceremonyInit,
            ceremonyContribute,
            ceremonyFinalize,
            terminateCurvePool,
          } from ${JSON.stringify(pathToFileURL(CEREMONY_SCRIPT).href)};
          import { verifyCeremony } from ${JSON.stringify(pathToFileURL(VERIFY_SCRIPT).href)};

          const injectedTrustedPtau = new Map([[${JSON.stringify(pot5Sha256)}, 'test-allowlisted-pot5']]);
          try {
            await ceremonyInit({
              r1csPath: ${JSON.stringify(r1csPath)},
              ptauPath: ${JSON.stringify(ptauPath)},
              outDir: ${JSON.stringify(insecureDir)},
              participantsAllowlistPath: ${JSON.stringify(allowlistPath)},
              trustedPtauAllowlist: injectedTrustedPtau,
            });
            await ceremonyContribute({
              dir: ${JSON.stringify(insecureDir)},
              name: 'Contributor-Alice',
              participantId: 'alice-ed25519',
              signatureScheme: 'ed25519',
              signingKey: ${JSON.stringify(alicePriv.toString('hex'))},
              allowInsecureCliSecrets: true,
              contributedAt: new Date(1692806100 * 1000).toISOString(),
            });
            await ceremonyContribute({
              dir: ${JSON.stringify(insecureDir)},
              name: 'Contributor-Bob',
              participantId: 'bob-secp256k1',
              signatureScheme: 'secp256k1',
              signingKeyFile: ${JSON.stringify(bobKeyFile)},
              entropyFile: ${JSON.stringify(bobEntropyFile)},
              contributedAt: new Date(1692806200 * 1000).toISOString(),
            });
            const insecureFinal = await ceremonyFinalize({
              dir: ${JSON.stringify(insecureDir)},
              participantsAllowlistPath: ${JSON.stringify(allowlistPath)},
              beaconSource: 'drand',
              beaconRound: ${QUICKNET_ROUND_1000},
              beaconSignature: ${JSON.stringify(QUICKNET_ROUND_1000_SIG_HEX)},
              outArtifactsDir: ${JSON.stringify(insecureArtifactsDir)},
              trustedPtauAllowlist: injectedTrustedPtau,
            });
            assert.equal(insecureFinal.manifest.production_ready, false);
            assert.equal(insecureFinal.manifest.contributors[0].used_insecure_cli_secrets, true);

            const verifiedInsecure = await verifyCeremony({
              dir: ${JSON.stringify(insecureDir)},
              artifactsDir: ${JSON.stringify(insecureArtifactsDir)},
              participantsAllowlistPath: ${JSON.stringify(allowlistPath)},
              trustedPtauAllowlist: injectedTrustedPtau,
            });
            assert.equal(verifiedInsecure.ok, true);
            assert.equal(verifiedInsecure.productionReady, false);
          } finally {
            await terminateCurvePool();
          }
          process.exit(0);
          `,
        );
        execFileSync(process.execPath, [insecureCeremonyRunnerPath], {
          cwd: REPO_ROOT,
          stdio: 'pipe',
        });

        const prodManifest = JSON.parse(readFileSync(join(prodArtifactsDir, 'ceremony_manifest.json'), 'utf8'));
        expect(prodManifest.production_ready).toBe(true);
        expect(prodManifest.isDevArtifact).toBe(false);
        expect(prodManifest.participants_allowlist_sha256).toMatch(/^[0-9a-f]{64}$/);
        const vkJson = JSON.parse(readFileSync(join(prodArtifactsDir, 'verification_key.json'), 'utf8')) as SnarkjsVerifyingKey;
        const sdkEncoded = encodeSnarkjsVkToGnarkBytes(vkJson);
        expect(toHex(new Uint8Array(readFileSync(join(prodArtifactsDir, 'shield_joinsplit_v2.vk.bin'))))).toBe(
          toHex(sdkEncoded.verifyingKey),
        );

        // =========================================================================
        // Part B: Subprocess CLI Guards (untrusted ptau / missing allowlist / dev mode -> production_ready: false)
        // =========================================================================
        const devDir = join(tmpDir, 'cli_dev_ceremony');
        const devArtifactsDir = join(tmpDir, 'cli_dev_artifacts');

        // CLI refuses unknown ptau without --allow-untrusted-dev-ptau:
        expect(() =>
          execFileSync(
            process.execPath,
            [
              CEREMONY_SCRIPT,
              'init',
              '--r1cs',
              r1csPath,
              '--ptau',
              ptauPath,
              '--participants-allowlist',
              allowlistPath,
              '--out-dir',
              devDir,
            ],
            { cwd: REPO_ROOT, stdio: 'pipe' },
          ),
        ).toThrow();

        // CLI refuses missing --participants-allowlist without --allow-adhoc-participants:
        expect(() =>
          execFileSync(
            process.execPath,
            [
              CEREMONY_SCRIPT,
              'init',
              '--r1cs',
              r1csPath,
              '--ptau',
              ptauPath,
              '--allow-untrusted-dev-ptau',
              '--out-dir',
              devDir,
            ],
            { cwd: REPO_ROOT, stdio: 'pipe' },
          ),
        ).toThrow();

        // CLI dev init with --allow-untrusted-dev-ptau + --participants-allowlist succeeds (forces production_ready: false):
        execFileSync(
          process.execPath,
          [
            CEREMONY_SCRIPT,
            'init',
            '--r1cs',
            r1csPath,
            '--ptau',
            ptauPath,
            '--allow-untrusted-dev-ptau',
            '--participants-allowlist',
            allowlistPath,
            '--out-dir',
            devDir,
          ],
          { cwd: REPO_ROOT, stdio: 'pipe' },
        );

        // CLI rejects raw plaintext --signing-key on command line:
        expect(() =>
          execFileSync(
            process.execPath,
            [
              CEREMONY_SCRIPT,
              'contribute',
              '--dir',
              devDir,
              '--name',
              'Contributor-Alice',
              '--participant-id',
              'alice-ed25519',
              '--signing-key',
              alicePriv.toString('hex'),
            ],
            { cwd: REPO_ROOT, stdio: 'pipe' },
          ),
        ).toThrow();

        execFileSync(
          process.execPath,
          [
            CEREMONY_SCRIPT,
            'contribute',
            '--dir',
            devDir,
            '--name',
            'Contributor-Alice',
            '--participant-id',
            'alice-ed25519',
            '--sig-alg',
            'ed25519',
            '--signing-key-file',
            aliceKeyFile,
            '--entropy-file',
            aliceEntropyFile,
          ],
          { cwd: REPO_ROOT, stdio: 'pipe' },
        );

        execFileSync(
          process.execPath,
          [
            CEREMONY_SCRIPT,
            'contribute',
            '--dir',
            devDir,
            '--name',
            'Contributor-Bob',
            '--participant-id',
            'bob-secp256k1',
            '--sig-alg',
            'secp256k1',
            '--signing-key',
            'env:CEREMONY_BOB_KEY',
            '--entropy',
            'env:CEREMONY_BOB_ENTROPY',
          ],
          {
            cwd: REPO_ROOT,
            env: {
              ...process.env,
              CEREMONY_BOB_KEY: bobPriv.toString('hex'),
              CEREMONY_BOB_ENTROPY: randomBytes(32).toString('hex'),
            },
            stdio: 'pipe',
          },
        );

        // Finalize dev ceremony with custom dev drand BLS key whose round timestamp > Date.now():
        const futureGenesisSec = Math.floor(Date.now() / 1000) + 30;
        const cliDevDrand = signQuicknetDrandRound(5, drandBlsPriv);
        execFileSync(
          process.execPath,
          [
            CEREMONY_SCRIPT,
            'finalize',
            '--dir',
            devDir,
            '--participants-allowlist',
            allowlistPath,
            '--beacon-source',
            'drand',
            '--beacon-round',
            '5',
            '--beacon-signature',
            cliDevDrand.signatureHex,
            '--beacon-drand-pubkey',
            cliDevDrand.pubkeyHex,
            '--beacon-genesis-time',
            String(futureGenesisSec),
            '--beacon-period',
            '3',
            '--out-artifacts-dir',
            devArtifactsDir,
          ],
          { cwd: REPO_ROOT, stdio: 'pipe' },
        );

        const devManifest = JSON.parse(readFileSync(join(devArtifactsDir, 'ceremony_manifest.json'), 'utf8'));
        expect(devManifest.production_ready).toBe(false);
        expect(devManifest.isDevArtifact).toBe(true);

        // Production verify_ceremony.mjs without --allow-untrusted-dev-ptau MUST reject dev ceremony:
        expect(() =>
          execFileSync(
            process.execPath,
            [
              VERIFY_SCRIPT,
              '--dir',
              devDir,
              '--participants-allowlist',
              allowlistPath,
              '--artifacts-dir',
              devArtifactsDir,
            ],
            { cwd: REPO_ROOT, stdio: 'pipe' },
          ),
        ).toThrow();

        const cliVerifyOut = execFileSync(
          process.execPath,
          [
            VERIFY_SCRIPT,
            '--dir',
            devDir,
            '--participants-allowlist',
            allowlistPath,
            '--artifacts-dir',
            devArtifactsDir,
            '--allow-untrusted-dev-ptau',
          ],
          { cwd: REPO_ROOT, encoding: 'utf8' },
        );
        expect(cliVerifyOut).toContain('[verify_ceremony] VERIFIED production_ready=false');
      } finally {
        await ceremonyMod.terminateCurvePool();
        rmSync(tmpDir, { recursive: true, force: true });
      }
    },
    60_000,
  );

  it('[D/S-3 & D/S-14] enforces strict 1-to-1 node-aligned devnet/localnet ChainID allowlist (including node-simapp) and rejects dev Groth16 artifacts on every other ChainID', async () => {
    const allowedDevChainIds = [
      'trueopen-devnet-1',
      'trueopen-devnet-v0.6.11',
      'trueopen-devnet--1',
      'trueopen-localnet-1',
      'trueopen-e2e-ci',
      'trueopen-test-1',
      'trueopen-test-.x',
      'testing',
      'localnet',
      'devnet',
      'node-simapp',
    ];
    for (const devId of allowedDevChainIds) {
      expect(isAllowedDevShieldChainId(devId)).toBe(true);
      expect(isMainnetShieldChainId(devId)).toBe(false);
    }

    const rejectedChainIds: Array<string | undefined> = [
      undefined,
      '',
      '   ',
      ' trueopen-devnet-1',
      'trueopen-devnet-1 ',
      'TRUEOPEN-DEVNET-1',
      'trueopen-devnet-',
      'trueopen',
      'trueopen-1',
      'trueopen-2',
      'trueopen-mainnet',
      'trueopen-mainnet-1',
      'trueopen-main-1',
      'trueopen-beta-1',
      'trueopen-testnet-1',
      'trueopen_9000-1',
      'cosmos-1',
      'mainnet',
      'osmosis-1',
    ];
    for (const prodOrUnknownId of rejectedChainIds) {
      expect(isAllowedDevShieldChainId(prodOrUnknownId)).toBe(false);
      expect(isMainnetShieldChainId(prodOrUnknownId)).toBe(true);
    }

    const pinnedDevVkSha = '8632551aa30d00b7e708fdd2b5ab74cb9bd112233abb0d581a23d8d37533c2ee';
    expect(KNOWN_DEV_SHIELD_ARTIFACT_SHA256S.has(pinnedDevVkSha)).toBe(true);
    expect(isKnownDevShieldArtifactSha256(pinnedDevVkSha)).toBe(true);
    expect(isKnownDevShieldArtifactSha256(`0x${pinnedDevVkSha.toUpperCase()}`)).toBe(true);

    const devZkeyPath = resolve(REPO_ROOT, 'circuits/shield/build/shield_joinsplit_v2_final.zkey');
    const devVkBinPath = resolve(REPO_ROOT, 'circuits/shield/build/shield_joinsplit_v2.vk.bin');
    const hasLocalBuild = existsSync(devZkeyPath) && existsSync(devVkBinPath);
    const devVkArtifact: Uint8Array | string = hasLocalBuild
      ? new Uint8Array(readFileSync(devVkBinPath))
      : pinnedDevVkSha;

    if (hasLocalBuild) {
      expect(toHex(sha256(devVkArtifact as Uint8Array))).toBe(pinnedDevVkSha);
    }

    for (const prodId of rejectedChainIds) {
      expect(() =>
        assertProductionShieldArtifact(devVkArtifact, prodId !== undefined ? { chainId: prodId } : {}),
      ).toThrowError(
        expect.objectContaining({
          family: 'SDK_LOCAL',
          code: SHIELD_DEV_ARTIFACT_FORBIDDEN,
        }),
      );
    }

    for (const devId of ['trueopen-localnet-1', 'trueopen-devnet-1', 'node-simapp', 'devnet']) {
      expect(assertProductionShieldArtifact(devVkArtifact, { chainId: devId })).toBe(pinnedDevVkSha);
    }
    expect(() =>
      assertProductionShieldArtifact(devVkArtifact, {
        chainId: 'trueopen-localnet-1',
        allowDevArtifacts: false,
      }),
    ).toThrowError(expect.objectContaining({ code: SHIELD_DEV_ARTIFACT_FORBIDDEN }));

    for (const nonDevChain of ['trueopen-1', 'cosmos-1', 'trueopen_9000-1', '']) {
      await expect(
        proveShieldFast({ merkle_root: '1' }, 'unused.wasm', pinnedDevVkSha, {
          chainId: nonDevChain,
          useWorkerThread: false,
        }),
      ).rejects.toThrowError(
        expect.objectContaining({
          family: 'SDK_LOCAL',
          code: SHIELD_DEV_ARTIFACT_FORBIDDEN,
        }) as unknown as TrueOpenError,
      );
    }
  });
});
