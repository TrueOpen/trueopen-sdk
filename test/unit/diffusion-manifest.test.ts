import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import {
  diffusionModelManifestHash,
  parseDiffusionModelManifestV1,
  parseModelManifestV4,
  projectionFromManifest,
  chainProjectionHash,
  verifyManifestBytes,
  toolCallIdFormatOf,
  isDiffusionManifest,
  RUNTIME_CLASS_DIFFUSION,
} from '../../src/manifest/model-manifest';
import type { DiffusionModelManifestV1, ProfileManifestState } from '../../src/manifest/model-manifest';
import { ManifestSource } from '../../src/manifest/manifest-source';
import type { ManifestFetcher } from '../../src/manifest/manifest-source';
import { canonicalJsonBytes, parseStrictJson } from '../../src/codec/canonical-json';
import { toHex } from '../../src/util/bytes';

/**
 * Anchored to wire testdata/v1/hub/model_profile_diffusion_v1.json (manifest bytes, manifest_hash,
 * projection and registration digest) and testdata/v1/task/anchor_diffusion_v1.json (the registry
 * file the manifest names).
 */
const P = JSON.parse(readFileSync('third_party/wire/testdata/v1/hub/model_profile_diffusion_v1.json', 'utf8'));
const A = JSON.parse(readFileSync('third_party/wire/testdata/v1/task/anchor_diffusion_v1.json', 'utf8'));
const vector = (name: string) => P.vectors.find((v: { name: string }) => v.name === name);
const enc = new TextEncoder();
const BYTES = enc.encode(vector('diffusion_model_manifest_v1').payload_utf8 as string);
const PROJ = P.projection;

function state(overrides: Partial<ProfileManifestState> = {}): ProfileManifestState {
  return {
    modelId: PROJ.model_id,
    profileVersion: BigInt(PROJ.profile_version),
    manifestHash: PROJ.manifest_hash,
    manifestUri: PROJ.manifest_uri,
    previousProfileVersion: BigInt(PROJ.previous_profile_version),
    tokenizerHash: PROJ.tokenizer_hash,
    schemaHash: PROJ.schema_hash,
    runtimeClass: PROJ.runtime_class,
    requiredTopK: BigInt(PROJ.required_top_k),
    taskTypes: PROJ.task_types,
    generationType: PROJ.generation_type,
    resourceTier: BigInt(PROJ.resource_tier),
    minStake: BigInt(PROJ.min_stake.amount),
    challengeOpenWindowBlocks: BigInt(PROJ.challenge_open_window_blocks),
    pricing: {
      initialOutputPrice: BigInt(PROJ.pricing_profile.initial_output_price),
      minOrderValue: BigInt(PROJ.pricing_profile.min_order_value),
      verifyRatioBps: BigInt(PROJ.pricing_profile.verify_ratio_bps),
    },
    registrationDigest: `0x${vector('diffusion_registration').digest_hex}`,
    proposerAddress: P.proposer_address,
    registrationHash: P.manifest.ivc_registry.model_id,
    ...overrides,
  };
}
const REGISTRATION = { chainId: P.chain_id, registrationFee: { amount: BigInt(PROJ.registration_fee.amount), denom: PROJ.registration_fee.denom } };

describe('DiffusionModelProfileManifestV1 (H_V1 TRUEOPEN_DIFFUSION_MODEL_MANIFEST_V1)', () => {
  it('reproduces manifest_hash; the fixture object re-encodes to the payload bytes', () => {
    expect(toHex(diffusionModelManifestHash(BYTES))).toBe(vector('diffusion_model_manifest_v1').digest_hex);
    expect(toHex(canonicalJsonBytes(parseStrictJson(enc.encode(JSON.stringify(P.manifest)))))).toBe(toHex(BYTES));
  });

  it('parses the ivc_registry block', () => {
    const m = parseDiffusionModelManifestV1(BYTES);
    expect(isDiffusionManifest(m)).toBe(true);
    expect(m.ivcRegistry).toEqual({
      registryUri: P.manifest.ivc_registry.registry_uri,
      registrySha256: P.manifest.ivc_registry.registry_sha256,
      entry: 'image-a',
      modelId: P.manifest.ivc_registry.model_id,
      envClassId: P.manifest.ivc_registry.env_class_id,
    });
    expect(toolCallIdFormatOf(m)).toBeUndefined();
    // A V4 reader refuses it, and the diffusion reader refuses a V4 manifest.
    expect(() => parseModelManifestV4(BYTES)).toThrow(/sections differ/);
  });

  it('rebuilds the projection with empty parser references', () => {
    const projection = projectionFromManifest(parseDiffusionModelManifestV1(BYTES), {
      manifestHash: PROJ.manifest_hash, manifestUri: PROJ.manifest_uri, registrationFee: REGISTRATION.registrationFee,
    });
    expect(new TextDecoder().decode(canonicalJsonBytes(projection))).toBe(vector('diffusion_projection').payload_utf8);
    expect(toHex(chainProjectionHash(projection))).toBe(vector('diffusion_projection').digest_hex);
  });

  it('verifies against the chain by runtime_class, through the registration digest', () => {
    const v = verifyManifestBytes(BYTES, state(), REGISTRATION);
    expect(v.projectionFullyBound).toBe(true);
    expect(isDiffusionManifest(v.manifest)).toBe(true);
    // Under a text runtime class the V4 domain is used, so the hash does not match.
    expect(() => verifyManifestBytes(BYTES, state({ runtimeClass: 'CAUSAL_LM_PREFILL_LOGPROBS_V1' }))).toThrow(expect.objectContaining({ code: 'MANIFEST_HASH_MISMATCH' }));
    expect(() => verifyManifestBytes(BYTES, state({ registrationHash: `0x${'ab'.repeat(32)}` }))).toThrow(expect.objectContaining({ code: 'MANIFEST_PROJECTION_MISMATCH' }));
  });

  it('refuses an ivc_registry whose model_id is not the registration_hash', () => {
    const doc = JSON.parse(JSON.stringify(P.manifest));
    doc.ivc_registry.model_id = `0x${'ab'.repeat(32)}`;
    const bytes = canonicalJsonBytes(parseStrictJson(enc.encode(JSON.stringify(doc))));
    expect(() => parseDiffusionModelManifestV1(bytes)).toThrow(/registration_hash/);
    expect(state().runtimeClass).toBe(RUNTIME_CLASS_DIFFUSION);
  });
});

describe('ManifestSource.fetchIvcRegistry', () => {
  const manifest = parseDiffusionModelManifestV1(BYTES) as DiffusionModelManifestV1;
  const REGISTRY = enc.encode(A.registry_file_utf8 as string);
  const reader = { getProfileManifestState: async () => state() };
  function stub(bodies: Record<string, Uint8Array>): ManifestFetcher & { urls: string[] } {
    const urls: string[] = [];
    return Object.assign(async (url: string) => {
      urls.push(url);
      const b = bodies[url];
      if (b === undefined) throw new Error(`unexpected ${url}`);
      return b;
    }, { urls });
  }

  it('fetches the manifest, then the registry, and picks the pinned entry', async () => {
    const fetcher = stub({ [PROJ.manifest_uri]: BYTES, [manifest.ivcRegistry.registryUri]: REGISTRY });
    const src = new ManifestSource({ reader, fetcher });
    const m = await src.fetchManifest(PROJ.model_id, 1n);
    if (!isDiffusionManifest(m.manifest)) throw new Error('not diffusion');
    const r = await src.fetchIvcRegistry(m.manifest);
    expect(r.source).toBe('registry_uri');
    expect(r.model.name).toBe('image-a');
    expect(r.model.modelId).toBe(manifest.ivcRegistry.modelId.slice(2));
    expect(toHex(r.bytes)).toBe(toHex(REGISTRY));
    // The second read comes from the cache.
    expect((await src.fetchIvcRegistry(m.manifest)).source).toBe('cache');
    expect(fetcher.urls).toEqual([PROJ.manifest_uri, manifest.ivcRegistry.registryUri]);
  });

  it('refuses a body with another hash, then tries the mirror by registry_sha256', async () => {
    const mirrorUrl = `https://mirror.example/m/${manifest.ivcRegistry.registrySha256}.json`;
    const fetcher = stub({ [manifest.ivcRegistry.registryUri]: enc.encode('{}') });
    const trustedFetcher = stub({ [mirrorUrl]: REGISTRY });
    const r = await new ManifestSource({ reader, fetcher, trustedFetcher, mirrors: ['https://mirror.example/m/{manifest_hash}.json'] }).fetchIvcRegistry(manifest);
    expect(r.source).toBe('mirror');
    expect(r.attempts.map((a) => a.code)).toEqual(['IVC_REGISTRY_HASH_MISMATCH']);
  });

  it('fails with IVC_REGISTRY_UNAVAILABLE when no source matches', async () => {
    const fetcher = stub({ [manifest.ivcRegistry.registryUri]: enc.encode('{}') });
    await expect(new ManifestSource({ reader, fetcher }).fetchIvcRegistry(manifest)).rejects.toMatchObject({ code: 'IVC_REGISTRY_UNAVAILABLE' });
  });
});
