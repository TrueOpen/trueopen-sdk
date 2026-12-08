import { existsSync, readFileSync, statSync } from 'node:fs';
import { resolve } from 'node:path';
import { sha256 } from '../codec/hash';
import { TrueOpenError } from '../errors/errors';
import { toHex } from '../util/bytes';

export const SHIELD_DEV_ARTIFACT_FORBIDDEN = 'SHIELD_DEV_ARTIFACT_FORBIDDEN' as const;

/** Matches TrueOpen mainnet chain IDs (`trueopen-1` and `trueopen-mainnet*`). */
export const MAINNET_SHIELD_CHAIN_ID_RE = /^trueopen-mainnet|^trueopen-1$/;

/**
 * Exact SHA-256 digests (lowercase 64-char hex) of all deterministic dev Groth16 `.zkey`,
 * `.vk.bin`, and `_vk.json` artifacts checked into `circuits/shield/` (V2 + V1).
 *
 * These artifacts were generated from deterministic dev entropy and MUST NEVER be used for
 * proving or circuit registration on mainnet (`trueopen-1` / `trueopen-mainnet*`).
 */
export const KNOWN_DEV_SHIELD_ARTIFACT_SHA256S: ReadonlySet<string> = new Set<string>([
  // Universal ShieldJoinSplitV2 deterministic dev setup artifacts (`circuits/shield/build/`)
  'b1bdf22a098afc2291734a2111a6ff1bcf51316200471f006a0daae3486987fc', // shield_joinsplit_v2_final.zkey
  '8632551aa30d00b7e708fdd2b5ab74cb9bd112233abb0d581a23d8d37533c2ee', // shield_joinsplit_v2.vk.bin
  '207c771826b3cbefc28a9a0e50c70515823075dbb5945d005412dff96f99b70d', // shield_joinsplit_v2_vk.json

  // V1 deterministic dev setup `.zkey` artifacts (`circuits/shield/build/`)
  '010c2027dac6909a1dcad11e478f83a9badb77e406f0f2c10d2ccd8daaa59bbf', // create_session_v1_final.zkey
  '886e938577a073d620fc4ad5cc9ee0784d48d1dca0c441ea4481ddccddae7bf1', // deposit_session_v1_final.zkey
  'ba656142e8e2438eb4c762cce7eab74c32efb497776f6398a61409cf3ed6bf8a', // merge_split_v1_final.zkey
  'be9245ece411d01978eb1afadeac3040c315d96f273ffd302cfdec47fc10a0ae', // withdraw_v1_final.zkey

  // V1 deterministic dev setup `.vk.bin` artifacts (`circuits/shield/build/`)
  '161a95ae667b704bded7a83ab9fa21c159ba3ba117953056255b94f5c4c5be42', // create_session_v1.vk.bin
  '4313dfeafca9b1555ea4e59277e7f5f4e7af830b517c24a6b4ee066a346bdc8b', // deposit_session_v1.vk.bin
  '9e1a71a56f4aad28169285b1519031eef7e6ffff813ee9e7a68d62b8e5bc3ce1', // merge_split_v1.vk.bin
  '898cdf6a6598c8aaa7219d6f7a5f206eb86458b94c2a3cb88a7e1f2f13edbc34', // withdraw_v1.vk.bin

  // V1 historical testdata vector VK hashes (`circuits/shield/testdata/real_groth16_vectors.json`)
  'a4a6a9dbdfb03dffdc0b59eae135353b9367e5554ae6e642ab9f17ebb25c4638',
  '25f533bb3e11e04981b92f3fd8009903c6f34bc95494f95bf4b9e4e21906b5f9',
  '03ae8c9eff68918e0272a879256ef522d1e91d99a43b0a584981c09e3ab6b5ed',
  'ab75e8d0950a00d4092afbae2aa590a5773532d4b5bc9a51e7d4fd63e391c03b',
]);

export interface AssertProductionShieldArtifactOptions {
  /** Target chain ID (e.g. `'trueopen-1'`, `'trueopen-mainnet-1'`, `'trueopen-localnet-1'`). */
  readonly chainId?: string;
  /**
   * Explicit override:
   * - `false`: always reject known dev artifacts even on devnet/testnet or when `chainId` is omitted;
   * - `true`: explicitly allow dev artifacts;
   * - `undefined` (default): reject known dev artifacts on mainnet (`/^trueopen-mainnet|^trueopen-1$/`)
   *   and allow devnet/testnet/unit-test chain IDs seamlessly.
   */
  readonly allowDevArtifacts?: boolean;
}

const fileDigestCache = new Map<string, { readonly size: number; readonly mtimeMs: number; readonly sha256Hex: string }>();
const HEX64_RE = /^(?:0x)?([0-9a-fA-F]{64})$/;

/** Returns `true` when `chainId` names TrueOpen mainnet (`trueopen-1` or `trueopen-mainnet*`). */
export function isMainnetShieldChainId(chainId?: string): boolean {
  if (typeof chainId !== 'string') return false;
  return MAINNET_SHIELD_CHAIN_ID_RE.test(chainId.trim());
}

/** Returns `true` when `sha256Hex` (with or without `0x`) matches a known dev shield artifact. */
export function isKnownDevShieldArtifactSha256(sha256Hex: string): boolean {
  const m = HEX64_RE.exec(sha256Hex.trim());
  if (!m) return false;
  return KNOWN_DEV_SHIELD_ARTIFACT_SHA256S.has(m[1]!.toLowerCase());
}

function resolveArtifactSha256(bytesOrPath: Uint8Array | string, strictRead: boolean): string | undefined {
  if (bytesOrPath instanceof Uint8Array) {
    return toHex(sha256(bytesOrPath));
  }
  if (typeof bytesOrPath !== 'string' || bytesOrPath.trim() === '') {
    if (strictRead) {
      throw new TrueOpenError(
        'SDK_LOCAL',
        'SDK_LOCAL_SHIELD_INVALID',
        'shield artifact guard: expected non-empty artifact bytes or file path',
      );
    }
    return undefined;
  }

  const trimmed = bytesOrPath.trim();
  const hexMatch = HEX64_RE.exec(trimmed);
  if (hexMatch && !existsSync(trimmed)) {
    return hexMatch[1]!.toLowerCase();
  }

  const abs = resolve(trimmed);
  if (!existsSync(abs)) {
    if (strictRead) {
      throw new TrueOpenError(
        'SDK_LOCAL',
        'SDK_LOCAL_SHIELD_INVALID',
        `shield artifact guard: artifact file not found at ${abs}`,
      );
    }
    return undefined;
  }

  const st = statSync(abs);
  const cached = fileDigestCache.get(abs);
  if (cached !== undefined && cached.size === st.size && cached.mtimeMs === st.mtimeMs) {
    return cached.sha256Hex;
  }

  const digest = toHex(sha256(readFileSync(abs)));
  if (fileDigestCache.size >= 64) {
    const oldest = fileDigestCache.keys().next().value;
    if (oldest !== undefined) fileDigestCache.delete(oldest);
  }
  fileDigestCache.set(abs, { size: st.size, mtimeMs: st.mtimeMs, sha256Hex: digest });
  return digest;
}

/**
 * Guards against proving or registering circuits with deterministic dev `.zkey` / `.vk.bin`
 * artifacts on mainnet (`chainId === 'trueopen-1'` / `/^trueopen-mainnet|^trueopen-1$/`) or
 * whenever `allowDevArtifacts === false`.
 *
 * Throws `TrueOpenError('SDK_LOCAL', 'SHIELD_DEV_ARTIFACT_FORBIDDEN', ...)` on a forbidden dev
 * artifact. Allows devnet/testnet (`trueopen-localnet-1`, unit tests) seamlessly unless
 * `allowDevArtifacts: false` is explicitly passed.
 *
 * Returns the computed lowercase 64-char SHA-256 hex digest when resolved (or `''` for non-existent
 * mock paths when dev artifacts are permitted).
 */
export function assertProductionShieldArtifact(
  bytesOrPath: Uint8Array | string,
  opts: AssertProductionShieldArtifactOptions = {},
): string {
  const isMainnet = isMainnetShieldChainId(opts.chainId);
  const enforce =
    opts.allowDevArtifacts === false ||
    (isMainnet && opts.allowDevArtifacts !== true);

  const digest = resolveArtifactSha256(bytesOrPath, enforce);
  if (digest === undefined) {
    return '';
  }

  if (enforce && KNOWN_DEV_SHIELD_ARTIFACT_SHA256S.has(digest)) {
    const target = opts.chainId ? `chainId=${JSON.stringify(opts.chainId)}` : 'allowDevArtifacts=false';
    throw new TrueOpenError(
      'SDK_LOCAL',
      SHIELD_DEV_ARTIFACT_FORBIDDEN,
      `refusing to use known deterministic dev shield Groth16 artifact (sha256=${digest}) under ${target}; ` +
        'use finalized multi-party Phase-2 ceremony artifacts instead',
      {
        category: 'invalid',
        details: {
          artifactSha256: digest,
          ...(opts.chainId !== undefined ? { chainId: opts.chainId } : {}),
        },
      },
    );
  }

  return digest;
}
