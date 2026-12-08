import { execFileSync } from 'node:child_process';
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
  isKnownDevShieldArtifactSha256,
  isMainnetShieldChainId,
  proveShieldFast,
} from '../../src/shield/index';
import type { SnarkjsVerifyingKey } from '../../src/shield/index';
import { toHex } from '../../src/util/bytes';

/**
 * Compact 10-constraint BN254 Circom v2.2.3 R1CS fixture (`pubA`, `pubB`, `out` => 3 public inputs)
 * so full multi-party Phase-2 ceremony (`init` -> 2 independent contributions -> `beacon` + `finalize`
 * -> `verify_ceremony.mjs`) runs 100% offline in <2s and cleans up all temporary files.
 */
const MINI_10_CONSTRAINT_R1CS_B64 =
  'cjFjcwEAAAADAAAAAgAAAPQFAAAAAAAAAQAAAAIAAAAAAADwk/XhQ5FwuXlI6DMoXViBgbZFULgpoDHhck5kMAEAAAADAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABAAAABAAAAAAAAPCT9eFDkXC5eUjoMyhdWIGBtkVQuCmgMeFyTmQwAQAAAAQAAAAAAADwk/XhQ5FwuXlI6DMoXViBgbZFULgpoDHhck5kMAEAAAACAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACAAAAAwAAAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABQAAAAAAAPCT9eFDkXC5eUjoMyhdWIGBtkVQuCmgMeFyTmQwAQAAAAUAAAAAAADwk/XhQ5FwuXlI6DMoXViBgbZFULgpoDHhck5kMAEAAAACAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACAAAAAwAAAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABgAAAAAAAPCT9eFDkXC5eUjoMyhdWIGBtkVQuCmgMeFyTmQwAQAAAAYAAAAAAADwk/XhQ5FwuXlI6DMoXViBgbZFULgpoDHhck5kMAEAAAACAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACAAAAAwAAAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABwAAAAAAAPCT9eFDkXC5eUjoMyhdWIGBtkVQuCmgMeFyTmQwAQAAAAcAAAAAAADwk/XhQ5FwuXlI6DMoXViBgbZFULgpoDHhck5kMAEAAAACAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACAAAAAwAAAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACAAAAAAAAPCT9eFDkXC5eUjoMyhdWIGBtkVQuCmgMeFyTmQwAQAAAAgAAAAAAADwk/XhQ5FwuXlI6DMoXViBgbZFULgpoDHhck5kMAEAAAACAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACAAAAAwAAAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACQAAAAAAAPCT9eFDkXC5eUjoMyhdWIGBtkVQuCmgMeFyTmQwAQAAAAkAAAAAAADwk/XhQ5FwuXlI6DMoXViBgbZFULgpoDHhck5kMAEAAAACAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACAAAAAwAAAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACgAAAAAAAPCT9eFDkXC5eUjoMyhdWIGBtkVQuCmgMeFyTmQwAQAAAAoAAAAAAADwk/XhQ5FwuXlI6DMoXViBgbZFULgpoDHhck5kMAEAAAACAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACAAAAAwAAAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACwAAAAAAAPCT9eFDkXC5eUjoMyhdWIGBtkVQuCmgMeFyTmQwAQAAAAsAAAAAAADwk/XhQ5FwuXlI6DMoXViBgbZFULgpoDHhck5kMAEAAAACAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACAAAAAwAAAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADAAAAAAAAPCT9eFDkXC5eUjoMyhdWIGBtkVQuCmgMeFyTmQwAQAAAAwAAAAAAADwk/XhQ5FwuXlI6DMoXViBgbZFULgpoDHhck5kMAEAAAACAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACAAAAAQAAAAAAAPCT9eFDkXC5eUjoMyhdWIGBtkVQuCmgMeFyTmQwAwAAAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQAAAEAAAAAAAAAAIAAAAAEAAPCT9eFDkXC5eUjoMyhdWIGBtkVQuCmgMeFyTmQwDQAAAAEAAAACAAAAAAAAAA4AAAAAAAAACgAAAAMAAABoAAAAAAAAAAAAAAAAAAAAAQAAAAAAAAACAAAAAAAAAAMAAAAAAAAABAAAAAAAAAAFAAAAAAAAAAYAAAAAAAAABwAAAAAAAAAIAAAAAAAAAAkAAAAAAAAACgAAAAAAAAALAAAAAAAAAAwAAAAAAAAA';

const REPO_ROOT = resolve(__dirname, '../..');
const CEREMONY_SCRIPT = resolve(REPO_ROOT, 'circuits/shield/scripts/ceremony_phase2.mjs');
const VERIFY_SCRIPT = resolve(REPO_ROOT, 'circuits/shield/scripts/verify_ceremony.mjs');

describe('Production Phase-2 Groth16 Trusted Setup Ceremony & Mainnet Dev-Artifact Guard', () => {
  it(
    'runs end-to-end Phase-2 ceremony (init -> 2 contributions -> beacon finalize) + verify_ceremony.mjs and rejects tampering',
    async () => {
      const tmpDir = mkdtempSync(join(tmpdir(), 'trueopen-ceremony-e2e-'));
      try {
        const r1csPath = join(tmpDir, 'mini_joinsplit.r1cs');
        writeFileSync(r1csPath, Buffer.from(MINI_10_CONSTRAINT_R1CS_B64, 'base64'));

        // Build a compact pot5 Phase-1 ptau inside tmpDir using circuits/shield/node_modules/snarkjs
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

        // 1. init
        execFileSync(
          process.execPath,
          [CEREMONY_SCRIPT, 'init', '--r1cs', r1csPath, '--ptau', ptauPath, '--out-dir', ceremonyDir],
          { cwd: REPO_ROOT, stdio: 'pipe' },
        );
        expect(existsSync(join(ceremonyDir, '0000.zkey'))).toBe(true);
        expect(existsSync(join(ceremonyDir, 'ceremony_transcript.json'))).toBe(true);

        // 2. contribute #1 (direct hex entropy) + contribute #2 (env entropy)
        execFileSync(
          process.execPath,
          [
            CEREMONY_SCRIPT,
            'contribute',
            '--dir',
            ceremonyDir,
            '--name',
            'Contributor-Alice',
            '--entropy',
            '0x' + 'a1'.repeat(32),
          ],
          { cwd: REPO_ROOT, stdio: 'pipe' },
        );
        execFileSync(
          process.execPath,
          [
            CEREMONY_SCRIPT,
            'contribute',
            '--dir',
            ceremonyDir,
            '--name',
            'Contributor-Bob',
            '--entropy',
            'env:BOB_SECRET_ENTROPY',
          ],
          {
            cwd: REPO_ROOT,
            env: { ...process.env, BOB_SECRET_ENTROPY: 'bob-hardware-rng-entropy-2026' },
            stdio: 'pipe',
          },
        );
        expect(existsSync(join(ceremonyDir, '0001.zkey'))).toBe(true);
        expect(existsSync(join(ceremonyDir, '0002.zkey'))).toBe(true);

        // 3. finalize with public randomness beacon (default 2^10 = 1024 hash iterations)
        const beaconHex = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
        execFileSync(
          process.execPath,
          [
            CEREMONY_SCRIPT,
            'finalize',
            '--dir',
            ceremonyDir,
            '--beacon-hex',
            beaconHex,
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
        expect(manifest.isDevArtifact).toBe(false);
        expect(manifest.circuitName).toBe('shield_joinsplit_v2_bn254');
        expect(manifest.contributorCount).toBe(2);
        expect(manifest.beacon.beaconHex).toBe(beaconHex);
        expect(manifest.beacon.iterations).toBe(1024);

        // Verify exported gnark .vk.bin matches SDK's canonical encodeSnarkjsVkToGnarkBytes byte-for-byte!
        const vkJson = JSON.parse(readFileSync(vkJsonPath, 'utf8')) as SnarkjsVerifyingKey;
        const sdkEncoded = encodeSnarkjsVkToGnarkBytes(vkJson);
        const diskVkBin = new Uint8Array(readFileSync(vkBinPath));
        expect(diskVkBin.length).toBe(64 + 3 * 128 + 4 + (sdkEncoded.publicInputCount + 1) * 64);
        const icLenHeader = new DataView(diskVkBin.buffer, diskVkBin.byteOffset, diskVkBin.byteLength).getUint32(
          64 + 3 * 128,
          false,
        );
        expect(icLenHeader).toBe(sdkEncoded.publicInputCount + 1);
        expect(toHex(diskVkBin)).toBe(toHex(sdkEncoded.verifyingKey));
        expect(manifest.artifacts.gnarkVkBinSha256).toBe(toHex(sdkEncoded.verifyingKeyHash));

        // Ceremony artifacts pass mainnet dev-artifact guard on 'trueopen-1'!
        expect(() => assertProductionShieldArtifact(finalZkeyPath, { chainId: 'trueopen-1' })).not.toThrow();
        expect(() => assertProductionShieldArtifact(diskVkBin, { chainId: 'trueopen-1' })).not.toThrow();

        // 4. Independent verification via verify_ceremony.mjs succeeds with exit code 0!
        const verifyStdout = execFileSync(
          process.execPath,
          [VERIFY_SCRIPT, '--dir', ceremonyDir, '--artifacts-dir', artifactsDir],
          { cwd: REPO_ROOT, encoding: 'utf8' },
        );
        expect(verifyStdout).toContain('[verify_ceremony] VERIFIED');
        expect(verifyStdout).toContain('contributors=2');

        // 5. Negative check A: tampering a byte of gnark vk.bin makes verify_ceremony.mjs exit non-zero!
        const tamperedVk = new Uint8Array(diskVkBin);
        tamperedVk[10] = tamperedVk[10]! ^ 0xff;
        writeFileSync(vkBinPath, tamperedVk);
        expect(() =>
          execFileSync(
            process.execPath,
            [VERIFY_SCRIPT, '--dir', ceremonyDir, '--artifacts-dir', artifactsDir],
            { cwd: REPO_ROOT, stdio: 'pipe' },
          ),
        ).toThrow();
        // Restore vk.bin
        writeFileSync(vkBinPath, diskVkBin);

        // 6. Negative check B: tampering with ceremony_transcript.json hash chain exits non-zero!
        const transcriptPath = join(ceremonyDir, 'ceremony_transcript.json');
        const transcript = JSON.parse(readFileSync(transcriptPath, 'utf8'));
        transcript.entries[1].contributorName = 'Mallory-Tampered';
        writeFileSync(transcriptPath, JSON.stringify(transcript, null, 2));
        expect(() =>
          execFileSync(
            process.execPath,
            [VERIFY_SCRIPT, '--dir', ceremonyDir, '--artifacts-dir', artifactsDir],
            { cwd: REPO_ROOT, stdio: 'pipe' },
          ),
        ).toThrow();
      } finally {
        rmSync(tmpDir, { recursive: true, force: true });
      }
    },
    30_000,
  );

  it('rejects known repository dev zkey & vk.bin artifacts on mainnet (trueopen-1) while allowing trueopen-localnet-1', async () => {
    expect(isMainnetShieldChainId('trueopen-1')).toBe(true);
    expect(isMainnetShieldChainId('trueopen-mainnet-1')).toBe(true);
    expect(isMainnetShieldChainId('trueopen-localnet-1')).toBe(false);
    expect(isMainnetShieldChainId('trueopen-testnet-1')).toBe(false);
    expect(isMainnetShieldChainId(undefined)).toBe(false);

    const devZkeyPath = resolve(REPO_ROOT, 'circuits/shield/build/shield_joinsplit_v2_final.zkey');
    const devVkBinPath = resolve(REPO_ROOT, 'circuits/shield/build/shield_joinsplit_v2.vk.bin');
    expect(existsSync(devZkeyPath)).toBe(true);
    expect(existsSync(devVkBinPath)).toBe(true);

    const devVkBytes = new Uint8Array(readFileSync(devVkBinPath));
    const devVkSha = toHex(sha256(devVkBytes));
    expect(KNOWN_DEV_SHIELD_ARTIFACT_SHA256S.has(devVkSha)).toBe(true);
    expect(isKnownDevShieldArtifactSha256(devVkSha)).toBe(true);
    expect(isKnownDevShieldArtifactSha256(`0x${devVkSha.toUpperCase()}`)).toBe(true);

    // Rejects on trueopen-1 and trueopen-mainnet-*
    for (const mainnetId of ['trueopen-1', 'trueopen-mainnet', 'trueopen-mainnet-1']) {
      expect(() => assertProductionShieldArtifact(devVkBytes, { chainId: mainnetId })).toThrowError(
        expect.objectContaining({
          family: 'SDK_LOCAL',
          code: SHIELD_DEV_ARTIFACT_FORBIDDEN,
        }),
      );
      expect(() => assertProductionShieldArtifact(devZkeyPath, { chainId: mainnetId })).toThrowError(
        expect.objectContaining({
          family: 'SDK_LOCAL',
          code: SHIELD_DEV_ARTIFACT_FORBIDDEN,
        }),
      );
    }

    // Allows devnet/localnet seamlessly unless allowDevArtifacts: false is explicitly set
    expect(assertProductionShieldArtifact(devVkBytes, { chainId: 'trueopen-localnet-1' })).toBe(devVkSha);
    expect(assertProductionShieldArtifact(devZkeyPath, { chainId: 'trueopen-localnet-1' })).toHaveLength(64);
    expect(() =>
      assertProductionShieldArtifact(devVkBytes, {
        chainId: 'trueopen-localnet-1',
        allowDevArtifacts: false,
      }),
    ).toThrowError(expect.objectContaining({ code: SHIELD_DEV_ARTIFACT_FORBIDDEN }));

    // Wired into proveShieldFast when chainId is provided!
    await expect(
      proveShieldFast({ merkle_root: '1' }, 'unused.wasm', devZkeyPath, {
        chainId: 'trueopen-1',
        useWorkerThread: false,
      }),
    ).rejects.toThrowError(
      expect.objectContaining({
        family: 'SDK_LOCAL',
        code: SHIELD_DEV_ARTIFACT_FORBIDDEN,
      }) as unknown as TrueOpenError,
    );
  });
});
