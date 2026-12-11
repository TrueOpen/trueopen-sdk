import { execFileSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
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
 * -> `verify_ceremony.mjs`) runs 100% offline in <3s and cleans up all temporary files.
 */
const MINI_10_CONSTRAINT_R1CS_B64 =
  'cjFjcwEAAAADAAAAAgAAAPQFAAAAAAAAAQAAAAIAAAAAAADwk/XhQ5FwuXlI6DMoXViBgbZFULgpoDHhck5kMAEAAAADAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABAAAABAAAAAAAAPCT9eFDkXC5eUjoMyhdWIGBtkVQuCmgMeFyTmQwAQAAAAQAAAAAAADwk/XhQ5FwuXlI6DMoXViBgbZFULgpoDHhck5kMAEAAAACAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACAAAAAwAAAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABQAAAAAAAPCT9eFDkXC5eUjoMyhdWIGBtkVQuCmgMeFyTmQwAQAAAAUAAAAAAADwk/XhQ5FwuXlI6DMoXViBgbZFULgpoDHhck5kMAEAAAACAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACAAAAAwAAAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABgAAAAAAAPCT9eFDkXC5eUjoMyhdWIGBtkVQuCmgMeFyTmQwAQAAAAYAAAAAAADwk/XhQ5FwuXlI6DMoXViBgbZFULgpoDHhck5kMAEAAAACAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACAAAAAwAAAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABwAAAAAAAPCT9eFDkXC5eUjoMyhdWIGBtkVQuCmgMeFyTmQwAQAAAAcAAAAAAADwk/XhQ5FwuXlI6DMoXViBgbZFULgpoDHhck5kMAEAAAACAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACAAAAAwAAAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACAAAAAAAAPCT9eFDkXC5eUjoMyhdWIGBtkVQuCmgMeFyTmQwAQAAAAgAAAAAAADwk/XhQ5FwuXlI6DMoXViBgbZFULgpoDHhck5kMAEAAAACAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACAAAAAwAAAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACQAAAAAAAPCT9eFDkXC5eUjoMyhdWIGBtkVQuCmgMeFyTmQwAQAAAAkAAAAAAADwk/XhQ5FwuXlI6DMoXViBgbZFULgpoDHhck5kMAEAAAACAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACAAAAAwAAAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACgAAAAAAAPCT9eFDkXC5eUjoMyhdWIGBtkVQuCmgMeFyTmQwAQAAAAoAAAAAAADwk/XhQ5FwuXlI6DMoXViBgbZFULgpoDHhck5kMAEAAAACAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACAAAAAwAAAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACwAAAAAAAPCT9eFDkXC5eUjoMyhdWIGBtkVQuCmgMeFyTmQwAQAAAAsAAAAAAADwk/XhQ5FwuXlI6DMoXViBgbZFULgpoDHhck5kMAEAAAACAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACAAAAAwAAAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADAAAAAAAAPCT9eFDkXC5eUjoMyhdWIGBtkVQuCmgMeFyTmQwAQAAAAwAAAAAAADwk/XhQ5FwuXlI6DMoXViBgbZFULgpoDHhck5kMAEAAAACAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACAAAAAQAAAAAAAPCT9eFDkXC5eUjoMyhdWIGBtkVQuCmgMeFyTmQwAwAAAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQAAAEAAAAAAAAAAIAAAAAEAAPCT9eFDkXC5eUjoMyhdWIGBtkVQuCmgMeFyTmQwDQAAAAEAAAACAAAAAAAAAA4AAAAAAAAACgAAAAMAAABoAAAAAAAAAAAAAAAAAAAAAQAAAAAAAAACAAAAAAAAAAMAAAAAAAAABAAAAAAAAAAFAAAAAAAAAAYAAAAAAAAABwAAAAAAAAAIAAAAAAAAAAkAAAAAAAAACgAAAAAAAAALAAAAAAAAAAwAAAAAAAAA';

const REPO_ROOT = resolve(__dirname, '../..');
const CEREMONY_SCRIPT = resolve(REPO_ROOT, 'circuits/shield/scripts/ceremony_phase2.mjs');
const VERIFY_SCRIPT = resolve(REPO_ROOT, 'circuits/shield/scripts/verify_ceremony.mjs');

function generateValidSecp256k1KeyHex(): string {
  // Valid non-zero scalar < secp256k1 order
  const buf = randomBytes(32);
  buf[0] = (buf[0]! & 0x7f) | 0x01;
  return buf.toString('hex');
}

describe('Production Phase-2 Groth16 Trusted Setup Ceremony & Strict Dev-Artifact Allowlist Guard', () => {
  it(
    '[S-1 / S-8] rejects untrusted ptau without flag, enforces >= 2 distinct cryptographically signed contributions (ed25519 + secp256k1), verifies drand/bitcoin beacon format, and marks untrusted dev ptau production_ready: false',
    async () => {
      const tmpDir = mkdtempSync(join(tmpdir(), 'trueopen-ceremony-e2e-'));
      try {
        const r1csPath = join(tmpDir, 'mini_joinsplit.r1cs');
        writeFileSync(r1csPath, Buffer.from(MINI_10_CONSTRAINT_R1CS_B64, 'base64'));

        // Build a compact pot5 Phase-1 ptau inside tmpDir (NOT in TRUSTED_PHASE1_PTAU_ALLOWLIST!)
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

        const ceremonyDir = join(tmpDir, 'ceremony');
        const artifactsDir = join(tmpDir, 'artifacts');

        // 1a. Negative check: unknown .ptau MUST be refused by default without --allow-untrusted-dev-ptau!
        expect(() =>
          execFileSync(
            process.execPath,
            [CEREMONY_SCRIPT, 'init', '--r1cs', r1csPath, '--ptau', ptauPath, '--out-dir', ceremonyDir],
            { cwd: REPO_ROOT, stdio: 'pipe' },
          ),
        ).toThrow();

        // 1b. With --allow-untrusted-dev-ptau, init succeeds and records untrustedDevPtau: true
        execFileSync(
          process.execPath,
          [
            CEREMONY_SCRIPT,
            'init',
            '--r1cs',
            r1csPath,
            '--ptau',
            ptauPath,
            '--out-dir',
            ceremonyDir,
            '--allow-untrusted-dev-ptau',
          ],
          { cwd: REPO_ROOT, stdio: 'pipe' },
        );
        expect(existsSync(join(ceremonyDir, '0000.zkey'))).toBe(true);

        // Generate distinct dynamic participant signing keys dynamically in test (never hardcoded!)
        const aliceEd25519KeyHex = randomBytes(32).toString('hex');
        const bobSecp256k1KeyHex = generateValidSecp256k1KeyHex();
        const aliceEntropyFile = join(tmpDir, 'alice-entropy.hex');
        writeFileSync(aliceEntropyFile, randomBytes(32).toString('hex'), { mode: 0o600 });

        // 2a. Negative check: unsigned contribution (missing --signing-key) MUST fail!
        expect(() =>
          execFileSync(
            process.execPath,
            [
              CEREMONY_SCRIPT,
              'contribute',
              '--dir',
              ceremonyDir,
              '--name',
              'Unsigned-Mallory',
              '--entropy-file',
              aliceEntropyFile,
            ],
            { cwd: REPO_ROOT, stdio: 'pipe' },
          ),
        ).toThrow();

        // 2b. Negative check [S-8]: shell metacharacters in --name or unsafe env var names MUST fail!
        expect(() =>
          execFileSync(
            process.execPath,
            [
              CEREMONY_SCRIPT,
              'contribute',
              '--dir',
              ceremonyDir,
              '--name',
              'Alice; rm -rf /',
              '--signing-key',
              aliceEd25519KeyHex,
            ],
            { cwd: REPO_ROOT, stdio: 'pipe' },
          ),
        ).toThrow();
        expect(() =>
          execFileSync(
            process.execPath,
            [
              CEREMONY_SCRIPT,
              'contribute',
              '--dir',
              ceremonyDir,
              '--name',
              'Alice',
              '--signing-key',
              aliceEd25519KeyHex,
              '--entropy',
              'env:PATH',
            ],
            { cwd: REPO_ROOT, stdio: 'pipe' },
          ),
        ).toThrow();

        // 2c. Contribution #1 signed with Ed25519
        execFileSync(
          process.execPath,
          [
            CEREMONY_SCRIPT,
            'contribute',
            '--dir',
            ceremonyDir,
            '--name',
            'Contributor-Alice',
            '--sig-alg',
            'ed25519',
            '--participant-id',
            'alice-ed25519',
            '--signing-key-file',
            (() => {
              const p = join(tmpDir, 'alice.key');
              writeFileSync(p, aliceEd25519KeyHex, { mode: 0o600 });
              return p;
            })(),
            '--entropy-file',
            aliceEntropyFile,
          ],
          { cwd: REPO_ROOT, stdio: 'pipe' },
        );

        // Generate a realistic drand BLS signature fixture (48B G1 quicknet) -> randomness = SHA-256(sig)
        const drandSigHex = randomBytes(48).toString('hex');
        const drandBeaconHex = createHash('sha256').update(Buffer.from(drandSigHex, 'hex')).digest('hex');

        // 2d. Negative check: finalizing with only 1 contribution MUST fail default --min-contributions=2!
        expect(() =>
          execFileSync(
            process.execPath,
            [
              CEREMONY_SCRIPT,
              'finalize',
              '--dir',
              ceremonyDir,
              '--beacon-source',
              'drand',
              '--beacon-round',
              '4200000',
              '--beacon-signature',
              drandSigHex,
              '--out-artifacts-dir',
              artifactsDir,
            ],
            { cwd: REPO_ROOT, stdio: 'pipe' },
          ),
        ).toThrow();

        // 2e. Negative check: duplicate participant signing key under a different name MUST fail!
        expect(() =>
          execFileSync(
            process.execPath,
            [
              CEREMONY_SCRIPT,
              'contribute',
              '--dir',
              ceremonyDir,
              '--name',
              'Alice-Sybil-2',
              '--sig-alg',
              'ed25519',
              '--signing-key',
              aliceEd25519KeyHex,
            ],
            { cwd: REPO_ROOT, stdio: 'pipe' },
          ),
        ).toThrow();

        // 2f. Contribution #2 signed with secp256k1 + CEREMONY_* env entropy
        execFileSync(
          process.execPath,
          [
            CEREMONY_SCRIPT,
            'contribute',
            '--dir',
            ceremonyDir,
            '--name',
            'Contributor-Bob',
            '--sig-alg',
            'secp256k1',
            '--participant-id',
            'bob-secp256k1',
            '--signing-key',
            'env:CEREMONY_BOB_SIGNING_KEY',
            '--entropy',
            'env:CEREMONY_BOB_ENTROPY',
          ],
          {
            cwd: REPO_ROOT,
            env: {
              ...process.env,
              CEREMONY_BOB_SIGNING_KEY: bobSecp256k1KeyHex,
              CEREMONY_BOB_ENTROPY: randomBytes(32).toString('hex'),
            },
            stdio: 'pipe',
          },
        );
        expect(existsSync(join(ceremonyDir, '0001.zkey'))).toBe(true);
        expect(existsSync(join(ceremonyDir, '0002.zkey'))).toBe(true);

        // 3a. Negative check: operator-invented trivial beacon without valid drand/bitcoin proof MUST fail!
        expect(() =>
          execFileSync(
            process.execPath,
            [
              CEREMONY_SCRIPT,
              'finalize',
              '--dir',
              ceremonyDir,
              '--beacon-hex',
              '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
              '--out-artifacts-dir',
              artifactsDir,
            ],
            { cwd: REPO_ROOT, stdio: 'pipe' },
          ),
        ).toThrow();

        // 3b. Negative check: bitcoin-block beacon without >= 8 leading PoW zero hex digits MUST fail!
        expect(() =>
          execFileSync(
            process.execPath,
            [
              CEREMONY_SCRIPT,
              'finalize',
              '--dir',
              ceremonyDir,
              '--beacon-source',
              'bitcoin-block',
              '--beacon-height',
              '890000',
              '--beacon-hex',
              randomBytes(32).toString('hex'),
              '--out-artifacts-dir',
              artifactsDir,
            ],
            { cwd: REPO_ROOT, stdio: 'pipe' },
          ),
        ).toThrow();

        // 3c. Finalize with verifiable drand round + signature (SHA-256(sig) == beaconHex)
        execFileSync(
          process.execPath,
          [
            CEREMONY_SCRIPT,
            'finalize',
            '--dir',
            ceremonyDir,
            '--beacon-source',
            'drand',
            '--beacon-round',
            '4200000',
            '--beacon-signature',
            drandSigHex,
            '--beacon-hex',
            drandBeaconHex,
            '--beacon-iter',
            '10',
            '--out-artifacts-dir',
            artifactsDir,
          ],
          { cwd: REPO_ROOT, stdio: 'pipe' },
        );

        const finalZkeyPath = join(artifactsDir, 'shield_joinsplit_v2_final.zkey');
        const vkJsonPath = join(artifactsDir, 'verification_key.json');
        const vkBinPath = join(artifactsDir, 'shield_joinsplit_v2.vk.bin');
        const manifestPath = join(artifactsDir, 'ceremony_manifest.json');
        for (const f of [finalZkeyPath, vkJsonPath, vkBinPath, manifestPath]) {
          expect(existsSync(f)).toBe(true);
        }

        const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));
        // Because pot5_final.ptau is NOT in TRUSTED_PHASE1_PTAU_ALLOWLIST, manifest MUST mark production_ready: false!
        expect(manifest.production_ready).toBe(false);
        expect(manifest.isDevArtifact).toBe(true);
        expect(manifest.circuitName).toBe('shield_joinsplit_v2_bn254');
        expect(manifest.contributorCount).toBe(2);
        expect(manifest.beacon.source).toBe('drand');
        expect(manifest.beacon.beaconHex).toBe(drandBeaconHex);
        expect(manifest.beacon.iterations).toBe(1024);

        // Verify exported gnark .vk.bin matches SDK's canonical encodeSnarkjsVkToGnarkBytes byte-for-byte
        const vkJson = JSON.parse(readFileSync(vkJsonPath, 'utf8')) as SnarkjsVerifyingKey;
        const sdkEncoded = encodeSnarkjsVkToGnarkBytes(vkJson);
        const diskVkBin = new Uint8Array(readFileSync(vkBinPath));
        expect(toHex(diskVkBin)).toBe(toHex(sdkEncoded.verifyingKey));
        expect(manifest.artifacts.gnarkVkBinSha256).toBe(toHex(sdkEncoded.verifyingKeyHash));

        // 4a. Negative check: production verify_ceremony.mjs (without --allow-untrusted-dev-ptau) MUST reject untrusted ptau!
        expect(() =>
          execFileSync(
            process.execPath,
            [VERIFY_SCRIPT, '--dir', ceremonyDir, '--artifacts-dir', artifactsDir],
            { cwd: REPO_ROOT, stdio: 'pipe' },
          ),
        ).toThrow();

        // 4b. Dev verification with --allow-untrusted-dev-ptau verifies both participant signatures, MPC chain, and drand beacon!
        const verifyStdout = execFileSync(
          process.execPath,
          [VERIFY_SCRIPT, '--dir', ceremonyDir, '--artifacts-dir', artifactsDir, '--allow-untrusted-dev-ptau'],
          { cwd: REPO_ROOT, encoding: 'utf8' },
        );
        expect(verifyStdout).toContain('[verify_ceremony] VERIFIED production_ready=false');
        expect(verifyStdout).toContain('contributors=2');

        // 5. Negative check: requiring --min-contributions 3 when only 2 exist MUST fail verify_ceremony.mjs!
        expect(() =>
          execFileSync(
            process.execPath,
            [
              VERIFY_SCRIPT,
              '--dir',
              ceremonyDir,
              '--artifacts-dir',
              artifactsDir,
              '--allow-untrusted-dev-ptau',
              '--min-contributions',
              '3',
            ],
            { cwd: REPO_ROOT, stdio: 'pipe' },
          ),
        ).toThrow();

        // 6. Negative check: forging manifest.production_ready = true on an untrusted-ptau ceremony MUST fail verify_ceremony.mjs!
        const forgedManifest = { ...manifest, production_ready: true };
        writeFileSync(manifestPath, JSON.stringify(forgedManifest, null, 2));
        expect(() =>
          execFileSync(
            process.execPath,
            [VERIFY_SCRIPT, '--dir', ceremonyDir, '--artifacts-dir', artifactsDir, '--allow-untrusted-dev-ptau'],
            { cwd: REPO_ROOT, stdio: 'pipe' },
          ),
        ).toThrow();
        writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + '\n');

        // 7. Negative check: corrupting a participant's cryptographic signature (while recomputing transcript hash chain!) MUST fail verify_ceremony.mjs!
        const transcriptPath = join(ceremonyDir, 'ceremony_transcript.json');
        const origTranscriptText = readFileSync(transcriptPath, 'utf8');
        const tamperedSigScript = `
          import fs from 'node:fs';
          import { computeTranscriptEntryHash, sha256FileHex } from ${JSON.stringify(CEREMONY_SCRIPT)};
          const tp = ${JSON.stringify(transcriptPath)};
          const mp = ${JSON.stringify(manifestPath)};
          const t = JSON.parse(fs.readFileSync(tp, 'utf8'));
          // Flip last hex nibble of contribution #1 signature and rebuild valid hash chain!
          const origSig = t.entries[1].participantSignature;
          t.entries[1].participantSignature = origSig.slice(0, -1) + (origSig.endsWith('0') ? '1' : '0');
          let prev = '0'.repeat(64);
          for (let i = 0; i < t.entries.length; i++) {
            t.entries[i].prevTranscriptHash = prev;
            t.entries[i].entryHash = computeTranscriptEntryHash(t.entries[i]);
            prev = t.entries[i].entryHash;
          }
          t.headTranscriptHash = prev;
          fs.writeFileSync(tp, JSON.stringify(t, null, 2) + '\\n');
          const m = JSON.parse(fs.readFileSync(mp, 'utf8'));
          m.contributors[0].participantSignature = t.entries[1].participantSignature;
          m.headTranscriptHash = prev;
          m.transcriptSha256 = sha256FileHex(tp);
          fs.writeFileSync(mp, JSON.stringify(m, null, 2) + '\\n');
        `;
        execFileSync(process.execPath, ['--input-type=module', '-e', tamperedSigScript], {
          cwd: REPO_ROOT,
          stdio: 'pipe',
        });
        expect(() =>
          execFileSync(
            process.execPath,
            [VERIFY_SCRIPT, '--dir', ceremonyDir, '--artifacts-dir', artifactsDir, '--allow-untrusted-dev-ptau'],
            { cwd: REPO_ROOT, stdio: 'pipe' },
          ),
        ).toThrow();
        writeFileSync(transcriptPath, origTranscriptText);
      } finally {
        rmSync(tmpDir, { recursive: true, force: true });
      }
    },
    45_000,
  );

  it('[S-3 & S-14] enforces strict devnet/localnet ChainID allowlist and rejects dev Groth16 artifacts on every other ChainID (including empty, whitespace, custom, cosmos-1, trueopen-2, trueopen-testnet-1)', async () => {
    const allowedDevChainIds = [
      'trueopen-devnet-1',
      'trueopen-devnet-v0.6.11',
      'trueopen-localnet-1',
      'trueopen-e2e-ci',
      'trueopen-test-1',
      'testing',
      'localnet',
      'devnet',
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

    const devZkeyPath = resolve(REPO_ROOT, 'circuits/shield/build/shield_joinsplit_v2_final.zkey');
    const devVkBinPath = resolve(REPO_ROOT, 'circuits/shield/build/shield_joinsplit_v2.vk.bin');
    expect(existsSync(devZkeyPath)).toBe(true);
    expect(existsSync(devVkBinPath)).toBe(true);

    const devVkBytes = new Uint8Array(readFileSync(devVkBinPath));
    const devVkSha = toHex(sha256(devVkBytes));
    expect(KNOWN_DEV_SHIELD_ARTIFACT_SHA256S.has(devVkSha)).toBe(true);
    expect(isKnownDevShieldArtifactSha256(devVkSha)).toBe(true);
    expect(isKnownDevShieldArtifactSha256(`0x${devVkSha.toUpperCase()}`)).toBe(true);

    // Every non-allowlisted ChainID (including undefined, '', whitespace, cosmos-1, trueopen-2, trueopen_9000-1) MUST reject dev artifacts!
    for (const prodId of rejectedChainIds) {
      expect(() =>
        assertProductionShieldArtifact(devVkBytes, prodId !== undefined ? { chainId: prodId } : {}),
      ).toThrowError(
        expect.objectContaining({
          family: 'SDK_LOCAL',
          code: SHIELD_DEV_ARTIFACT_FORBIDDEN,
        }),
      );
      expect(() =>
        assertProductionShieldArtifact(devZkeyPath, prodId !== undefined ? { chainId: prodId } : {}),
      ).toThrowError(
        expect.objectContaining({
          family: 'SDK_LOCAL',
          code: SHIELD_DEV_ARTIFACT_FORBIDDEN,
        }),
      );
    }

    // Allowlisted devnet/localnet ChainIDs succeed unless allowDevArtifacts: false is explicitly set
    for (const devId of ['trueopen-localnet-1', 'trueopen-devnet-1', 'trueopen-e2e-1', 'trueopen-test-1', 'devnet']) {
      expect(assertProductionShieldArtifact(devVkBytes, { chainId: devId })).toBe(devVkSha);
    }
    expect(assertProductionShieldArtifact(devZkeyPath, { chainId: 'trueopen-localnet-1' })).toHaveLength(64);
    expect(() =>
      assertProductionShieldArtifact(devVkBytes, {
        chainId: 'trueopen-localnet-1',
        allowDevArtifacts: false,
      }),
    ).toThrowError(expect.objectContaining({ code: SHIELD_DEV_ARTIFACT_FORBIDDEN }));

    // Wired into proveShieldFast on custom/non-allowlisted chain IDs too!
    for (const nonDevChain of ['trueopen-1', 'cosmos-1', 'trueopen_9000-1', '']) {
      await expect(
        proveShieldFast({ merkle_root: '1' }, 'unused.wasm', devZkeyPath, {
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
