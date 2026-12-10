import { framedHashV1 } from '../codec/domain-hash';
import { canonicalJsonBytes, parseStrictJson } from '../codec/canonical-json';
import type { CanonicalJsonValue } from '../codec/canonical-json';
import { bytesEqual } from '../util/bytes';
import { hash32Text, isHash32Text } from '../codec/hash32';
import { TrueOpenError } from '../errors/errors';

/** H_V1 domain of manifest_hash. */
export const DOMAIN_MODEL_MANIFEST_V4 = 'TRUEOPEN_MODEL_MANIFEST_V4';
/** H_V1 domain of the manifest_hash of a diffusion profile (wire#69 ANCHOR_DIFFUSION_STEP_SAMPLING_V1 §8). */
export const DOMAIN_DIFFUSION_MODEL_MANIFEST_V1 = 'TRUEOPEN_DIFFUSION_MODEL_MANIFEST_V1';

/** runtime_class of a text profile. */
export const RUNTIME_CLASS_TEXT = 'CAUSAL_LM_PREFILL_LOGPROBS_V1';
/** runtime_class of an image/video (diffusion) profile; its manifest is DiffusionModelProfileManifestV1. */
export const RUNTIME_CLASS_DIFFUSION = 'DIFFUSION_STEP_SAMPLE_V1';
/** runtime_class of an ivc4 distilled chunked-3D-VAE video profile; its manifest is DiffusionModelProfileManifestV1. */
export const RUNTIME_CLASS_IVC4 = 'ivc4';
/** runtime_class of a SPEECH_TRANSCRIBE_V1 deterministic ASR profile; its manifest is DiffusionModelProfileManifestV1. */
export const RUNTIME_CLASS_SPEECH_TRANSCRIBE = 'SPEECH_TRANSCRIBE_V1';
/** All runtime_class values whose manifest uses DiffusionModelProfileManifestV1 and whose output is delivered as one whole verified file. */
export const WHOLE_FILE_VERIFIABLE_RUNTIME_CLASSES = [
  'DIFFUSION_STEP_SAMPLE_V1',
  'ivc4',
  'SPEECH_TRANSCRIBE_V1',
] as const;
export type WholeFileVerifiableRuntimeClass = (typeof WHOLE_FILE_VERIFIABLE_RUNTIME_CLASSES)[number];

/** Whether a runtime_class uses DiffusionModelProfileManifestV1 and whole-file delivery (DIFFUSION_STEP_SAMPLE_V1, ivc4, SPEECH_TRANSCRIBE_V1). */
export function isDiffusionLikeRuntimeClass(rc: string | undefined | null): boolean {
  return rc === 'DIFFUSION_STEP_SAMPLE_V1' || rc === 'ivc4' || rc === 'SPEECH_TRANSCRIBE_V1';
}
/** H_V1 domain of chain_projection_hash. */
export const DOMAIN_MODEL_CHAIN_PROJECTION_V3 = 'TRUEOPEN_MODEL_CHAIN_PROJECTION_V3';
/** H_V1 domain of ProfileState.registration_digest. */
export const DOMAIN_MODEL_REGISTRATION_DIGEST_V3 = 'TRUEOPEN_MODEL_REGISTRATION_DIGEST_V3';

/** Protocol constant max_manifest_bytes: 4 MiB, counted after decompression. */
export const MAX_MANIFEST_BYTES = 4 * 1024 * 1024;

export const MANIFEST_VERSION_V4 = 4;
export const DIFFUSION_MANIFEST_VERSION_V1 = 1;

type JsonObject = { readonly [key: string]: CanonicalJsonValue };

/** Top-level sections of a V4 manifest; the key set must match exactly. */
const MANIFEST_V4_SECTIONS = [
  'artifacts',
  'batch_verification',
  'identity',
  'manifest_version',
  'metadata',
  'model_config_summary',
  'output_decoding',
  'pricing_profile',
  'profile_spec',
  'reasoning_parsing',
  'runtime_requirements',
  'source',
  'timeout_bootstrap_profile',
  'tool_calling',
  'verification_profile',
  'verification_thresholds',
] as const;

/**
 * Top-level sections of a DiffusionModelProfileManifestV1: the V4 sections without output_decoding,
 * tool_calling and reasoning_parsing, plus ivc_registry.
 */
const DIFFUSION_MANIFEST_V1_SECTIONS = [
  ...MANIFEST_V4_SECTIONS.filter((k) => k !== 'output_decoding' && k !== 'tool_calling' && k !== 'reasoning_parsing'),
  'ivc_registry',
].sort();

/** A strictly parsed V4 manifest. `raw` is the full parsed document. */
export interface ModelManifestV4 {
  readonly raw: JsonObject;
  /** Hash32 text, `0x` + 64 lowercase hex, as the manifest spells it. */
  readonly modelId: string;
  readonly profileVersion: bigint;
  readonly previousProfileVersion: bigint;
}

/** The manifest's `ivc_registry` block: where the step checker registry is and which entry the profile pins. */
export interface IvcRegistryRefV1 {
  /** https or ipfs, the manifest_uri syntax. */
  readonly registryUri: string;
  /** SHA-256 of the registry file's bytes, Hash32 text. */
  readonly registrySha256: string;
  /** The entry's name in the registry. */
  readonly entry: string;
  /** The entry's model id, Hash32 text; equals the evidence requirement's registration_hash. */
  readonly modelId: string;
  /** The checker's environment class id: 64 lowercase hex, no 0x. */
  readonly envClassId: string;
}

/**
 * A strictly parsed DiffusionModelProfileManifestV1 (wire#69 ANCHOR_DIFFUSION_STEP_SAMPLING_V1 §8).
 * It has the V4 identity fields; `raw` has no parser blocks.
 */
export interface DiffusionModelManifestV1 extends ModelManifestV4 {
  readonly ivcRegistry: IvcRegistryRefV1;
}

/** Whether a parsed manifest is a diffusion one. */
export function isDiffusionManifest(m: ModelManifestV4): m is DiffusionModelManifestV1 {
  return 'ivcRegistry' in m;
}

function invalid(code: string, message: string): TrueOpenError {
  return new TrueOpenError('DATA', code, `model manifest: ${message}`);
}

function schemaError(message: string): TrueOpenError {
  return invalid('MANIFEST_SCHEMA_INVALID', message);
}

/** manifest_hash = H_V1("TRUEOPEN_MODEL_MANIFEST_V4", manifest bytes). Raw 32 bytes. */
export function modelManifestHash(bytes: Uint8Array): Uint8Array {
  return framedHashV1(DOMAIN_MODEL_MANIFEST_V4, bytes);
}

/** manifest_hash of a diffusion profile = H_V1("TRUEOPEN_DIFFUSION_MODEL_MANIFEST_V1", manifest bytes). Raw 32 bytes. */
export function diffusionModelManifestHash(bytes: Uint8Array): Uint8Array {
  return framedHashV1(DOMAIN_DIFFUSION_MODEL_MANIFEST_V1, bytes);
}

function isObject(v: CanonicalJsonValue | undefined): v is JsonObject {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function section(root: JsonObject, name: string): JsonObject {
  const v = root[name];
  if (!isObject(v)) throw schemaError(`${name} must be an object`);
  return v;
}

function uint(obj: JsonObject, path: string, key: string): bigint {
  const v = obj[key];
  if (typeof v !== 'bigint' || v < 0n) throw schemaError(`${path}.${key} must be a non-negative integer`);
  return v;
}

function hash32(obj: JsonObject, path: string, key: string): string {
  const v = obj[key];
  if (!isHash32Text(v)) throw schemaError(`${path}.${key} must be 0x followed by 64 lowercase hex characters`);
  return v;
}

function text(obj: JsonObject, path: string, key: string): string {
  const v = obj[key];
  if (typeof v !== 'string') throw schemaError(`${path}.${key} must be a string`);
  return v;
}

/** No value in a V4 manifest is signed; a negative integer anywhere is a schema error. */
function rejectNegative(v: CanonicalJsonValue, path: string): void {
  if (typeof v === 'bigint') {
    if (v < 0n) throw schemaError(`${path} must not be negative`);
  } else if (Array.isArray(v)) {
    v.forEach((x, i) => rejectNegative(x, `${path}[${i}]`));
  } else if (isObject(v)) {
    for (const [k, x] of Object.entries(v)) rejectNegative(x, `${path}.${k}`);
  }
}

/** Parses the document and checks the exact top-level section set and the manifest version. */
function parseSections(bytes: Uint8Array, sections: readonly string[], version: number, kind: string): JsonObject {
  const doc = parseStrictJson(bytes);
  if (!isObject(doc)) throw schemaError('top level must be an object');

  const keys = Object.keys(doc).sort();
  const missing = sections.filter((k) => !(k in doc));
  const unknown = keys.filter((k) => !sections.includes(k));
  if (missing.length > 0 || unknown.length > 0) {
    throw schemaError(`top-level sections differ from ${kind} (missing: [${missing.join(', ')}], unknown: [${unknown.join(', ')}])`);
  }
  if (doc['manifest_version'] !== BigInt(version)) throw schemaError(`manifest_version must be ${version}`);
  rejectNegative(doc, 'manifest');

  for (const name of sections) {
    if (name !== 'manifest_version') section(doc, name);
  }
  return doc;
}

/** The fields of the sections V4 and diffusion manifests share that enter the chain projection. */
function checkCommonFields(doc: JsonObject): ModelManifestV4 {
  const identity = section(doc, 'identity');
  const modelId = hash32(identity, 'identity', 'model_id');
  const profileVersion = uint(identity, 'identity', 'profile_version');
  if (profileVersion === 0n) throw schemaError('identity.profile_version must be positive');
  const previousProfileVersion = uint(identity, 'identity', 'previous_profile_version');
  text(identity, 'identity', 'display_name');

  hash32(section(doc, 'artifacts'), 'artifacts', 'tokenizer_hash');

  const runtime = section(doc, 'runtime_requirements');
  text(runtime, 'runtime_requirements', 'runtime_class');
  uint(runtime, 'runtime_requirements', 'required_top_k');

  const spec = section(doc, 'profile_spec');
  uint(spec, 'profile_spec', 'challenge_open_window_blocks');
  text(spec, 'profile_spec', 'generation_type');
  uint(spec, 'profile_spec', 'resource_tier');
  hash32(spec, 'profile_spec', 'schema_hash');
  const stake = spec['min_stake'];
  if (!isObject(stake)) throw schemaError('profile_spec.min_stake must be an object');
  uint(stake, 'profile_spec.min_stake', 'amount');
  text(stake, 'profile_spec.min_stake', 'denom');
  const taskTypes = spec['task_types'];
  if (!Array.isArray(taskTypes) || taskTypes.length === 0 || !taskTypes.every((t) => typeof t === 'string')) {
    throw schemaError('profile_spec.task_types must be a non-empty string array');
  }

  const pricing = section(doc, 'pricing_profile');
  for (const k of ['initial_output_price', 'min_order_value', 'verify_ratio_bps']) uint(pricing, 'pricing_profile', k);

  hash32(section(doc, 'verification_profile'), 'verification_profile', 'evidence_schema_hash');

  return { raw: doc, modelId, profileVersion, previousProfileVersion };
}

/**
 * Strictly parses manifest bytes and validates the V4 schema fields the SDK relies on:
 * the exact top-level section set, manifest_version 4, and the type of every field
 * that enters the chain projection. Canonical form is checked separately by
 * verifyManifestBytes (re-encode and compare bytes).
 */
export function parseModelManifestV4(bytes: Uint8Array): ModelManifestV4 {
  return checkCommonFields(parseSections(bytes, MANIFEST_V4_SECTIONS, MANIFEST_VERSION_V4, 'V4'));
}

/**
 * Strictly parses a DiffusionModelProfileManifestV1 (wire#69 ANCHOR_DIFFUSION_STEP_SAMPLING_V1 §8,
 * ADR-0047 ivc4 & SPEECH_TRANSCRIBE_V1): the exact section set, manifest_version 1, the projection
 * fields as for V4, runtime_class in WHOLE_FILE_VERIFIABLE_RUNTIME_CLASSES, and `ivc_registry`,
 * whose model_id must equal the registration_hash of the one WORKER_ANCHOR_OPENING requirement of version 3.
 */
export function parseDiffusionModelManifestV1(bytes: Uint8Array): DiffusionModelManifestV1 {
  const doc = parseSections(bytes, DIFFUSION_MANIFEST_V1_SECTIONS, DIFFUSION_MANIFEST_VERSION_V1, 'DiffusionModelProfileManifestV1');
  const common = checkCommonFields(doc);
  const rc = section(doc, 'runtime_requirements')['runtime_class'];
  if (typeof rc !== 'string' || !isDiffusionLikeRuntimeClass(rc)) {
    throw schemaError(`runtime_requirements.runtime_class must be one of ${WHOLE_FILE_VERIFIABLE_RUNTIME_CLASSES.join(', ')}`);
  }

  const reg = section(doc, 'ivc_registry');
  const registryUri = text(reg, 'ivc_registry', 'registry_uri');
  if (!/^(https|ipfs):\/\//.test(registryUri)) throw schemaError('ivc_registry.registry_uri must be an https:// or ipfs:// URI');
  const registrySha256 = hash32(reg, 'ivc_registry', 'registry_sha256');
  const entry = text(reg, 'ivc_registry', 'entry');
  if (entry === '') throw schemaError('ivc_registry.entry must not be empty');
  const modelId = hash32(reg, 'ivc_registry', 'model_id');
  const envClassId = text(reg, 'ivc_registry', 'env_class_id');
  if (!/^[0-9a-f]{64}$/.test(envClassId)) throw schemaError('ivc_registry.env_class_id must be 64 lowercase hex characters');

  const schema = section(doc, 'verification_profile')['evidence_schema'];
  const reqs = isObject(schema) ? schema['required_infer_evidence'] : undefined;
  const only = Array.isArray(reqs) && reqs.length === 1 && isObject(reqs[0]) ? reqs[0] : undefined;
  if (only === undefined || only['evidence_kind'] !== 'WORKER_ANCHOR_OPENING' || only['commitment_schema_version'] !== 3n) {
    throw schemaError('verification_profile.evidence_schema must have exactly one WORKER_ANCHOR_OPENING requirement of version 3');
  }
  if (only['registration_hash'] !== modelId) {
    throw schemaError('ivc_registry.model_id must equal the evidence requirement\'s registration_hash');
  }
  return { ...common, ivcRegistry: { registryUri, registrySha256, entry, modelId, envClassId } };
}

/** Alias of parseDiffusionModelManifestV1. */
export const parseDiffusionManifest = parseDiffusionModelManifestV1;

/**
 * Manifest `tool_calling.call_id_format` (§7.2, closed enum): how a Provider's tool call ids are
 * formatted. It is not projected on chain (ADR-0028), so it is read from a verified manifest.
 */
export type ToolCallIdFormat = 'OPENAI_CALL_PREFIX' | 'MISTRAL_ALNUM_9';

export const TOOL_CALL_ID_FORMATS: readonly ToolCallIdFormat[] = ['OPENAI_CALL_PREFIX', 'MISTRAL_ALNUM_9'];

/**
 * The manifest's `tool_calling.call_id_format`, or undefined when `tool_calling` is `{}` (the
 * profile does not offer tool calling). Pass only a manifest that verified against the chain
 * (ManifestSource / verifyManifestBytes): the value is trusted because its bytes hash to the
 * on-chain manifest_hash. A non-empty block without a closed-set format violates §7.2 rule 2.
 */
export function toolCallIdFormatOf(manifest: ModelManifestV4): ToolCallIdFormat | undefined {
  if (isDiffusionManifest(manifest)) return undefined; // no tool calling
  const block = section(manifest.raw, 'tool_calling');
  if (Object.keys(block).length === 0) return undefined;
  const format = block['call_id_format'];
  if (typeof format !== 'string' || !(TOOL_CALL_ID_FORMATS as readonly string[]).includes(format)) {
    throw schemaError(`tool_calling.call_id_format must be one of ${TOOL_CALL_ID_FORMATS.join(', ')}`);
  }
  return format as ToolCallIdFormat;
}

/** Chain-side inputs of the projection that are not inside the manifest. */
export interface ProjectionChainInputs {
  /** manifest_hash as Hash32 text, `0x` + 64 lowercase hex. */
  readonly manifestHash: string;
  /** ProfileState.manifest_uri, byte for byte. Never taken from the manifest. */
  readonly manifestUri: string;
  readonly registrationFee: { readonly amount: bigint; readonly denom: string };
}

/**
 * Rebuilds the canonical ModelProfileProjection (the TRUEOPEN_MODEL_CHAIN_PROJECTION_V3
 * payload) from a parsed manifest plus the chain-side inputs.
 */
export function projectionFromManifest(m: ModelManifestV4, chain: ProjectionChainInputs): JsonObject {
  const d = m.raw;
  // A diffusion manifest has no parser blocks; both parser references are always {}.
  const parser = (name: string): JsonObject => (isDiffusionManifest(m) ? {} : section(d, name));
  const spec = section(d, 'profile_spec');
  const runtime = section(d, 'runtime_requirements');
  const identity = section(d, 'identity');
  return {
    batch_verification: section(d, 'batch_verification'),
    challenge_open_window_blocks: spec['challenge_open_window_blocks']!,
    generation_type: spec['generation_type']!,
    manifest_hash: chain.manifestHash,
    manifest_uri: chain.manifestUri,
    min_stake: spec['min_stake']!,
    model_id: identity['model_id']!,
    previous_profile_version: identity['previous_profile_version']!,
    pricing_profile: section(d, 'pricing_profile'),
    profile_version: identity['profile_version']!,
    reasoning_parser: parser('reasoning_parsing'),
    registration_fee: { amount: chain.registrationFee.amount, denom: chain.registrationFee.denom },
    required_top_k: runtime['required_top_k']!,
    resource_tier: spec['resource_tier']!,
    runtime_class: runtime['runtime_class']!,
    schema_hash: spec['schema_hash']!,
    source: section(d, 'source'),
    task_types: spec['task_types']!,
    timeout_bootstrap_profile: section(d, 'timeout_bootstrap_profile'),
    tokenizer_hash: section(d, 'artifacts')['tokenizer_hash']!,
    tool_call_parser: parser('tool_calling'),
    verification_profile: section(d, 'verification_profile'),
    verification_thresholds: section(d, 'verification_thresholds'),
  };
}

/** chain_projection_hash = H_V1("TRUEOPEN_MODEL_CHAIN_PROJECTION_V3", canonical_json_v1(projection)). */
export function chainProjectionHash(projection: JsonObject): Uint8Array {
  return framedHashV1(DOMAIN_MODEL_CHAIN_PROJECTION_V3, canonicalJsonBytes(projection));
}

export interface RegistrationDigestInput {
  readonly chainId: string;
  /** Raw 32 bytes. */
  readonly chainProjectionHash: Uint8Array;
  /** Hash32 text, `0x` + 64 lowercase hex. */
  readonly manifestHash: string;
  readonly profileVersion: bigint;
  readonly proposerAddress: string;
}

/** registration_digest = H_V1("TRUEOPEN_MODEL_REGISTRATION_DIGEST_V3", canonical_json_v1({...five keys})). */
export function registrationDigest(r: RegistrationDigestInput): Uint8Array {
  return framedHashV1(
    DOMAIN_MODEL_REGISTRATION_DIGEST_V3,
    canonicalJsonBytes({
      chain_id: r.chainId,
      chain_projection_hash: hash32Text(r.chainProjectionHash),
      manifest_hash: r.manifestHash,
      profile_version: r.profileVersion,
      proposer_address: r.proposerAddress,
    }),
  );
}

/**
 * The on-chain ProfileState fields a fetched manifest is compared against. Hash32
 * values are `0x` + 64 lowercase hex, the spelling the manifest also uses; enum names are given without their type
 * prefix (for example "SAMPLED", "TEXT_GENERATION").
 */
export interface ProfileManifestState {
  readonly modelId: string;
  readonly profileVersion: bigint;
  readonly manifestHash: string;
  readonly manifestUri: string;
  readonly previousProfileVersion: bigint;
  readonly tokenizerHash: string;
  readonly schemaHash: string;
  readonly runtimeClass: string;
  readonly requiredTopK: bigint;
  readonly taskTypes: readonly string[];
  readonly generationType: string;
  readonly resourceTier: bigint;
  readonly minStake: bigint;
  readonly challengeOpenWindowBlocks: bigint;
  readonly pricing: { readonly initialOutputPrice: bigint; readonly minOrderValue: bigint; readonly verifyRatioBps: bigint };
  /** Hash32 text, `0x` + 64 lowercase hex; empty when the node did not return it. */
  readonly registrationDigest: string;
  readonly proposerAddress: string;
  /**
   * The registration_hash of the evidence schema's WORKER_ANCHOR_OPENING requirement, Hash32 text;
   * empty when the profile sets none or the node did not return it. A diffusion manifest's
   * `ivc_registry.model_id` must equal it when set.
   */
  readonly registrationHash?: string;
}

/**
 * Optional full-projection check: with the chain ID and the registration fee coin the
 * projection was registered with, the rebuilt projection's registration digest must
 * equal ProfileState.registration_digest. This binds every projection field, not only
 * the ones ProfileManifestState carries.
 */
export interface RegistrationCheck {
  readonly chainId: string;
  readonly registrationFee: { readonly amount: bigint; readonly denom: string };
}

export interface VerifiedManifest {
  /** The exact canonical bytes that hash to manifest_hash. */
  readonly bytes: Uint8Array;
  readonly manifest: ModelManifestV4;
  /**
   * Whether every projection field was bound, via the registration digest.
   *
   * False means only the scalars ProfileState exposes over REST were compared. Fields
   * outside that set are then unbound -- `min_stake.denom` is the clearest case, because
   * ProfileState carries the amount as a bare uint64 with no denom to compare against. A
   * caller that needs the whole projection bound must pass RegistrationCheck and assert
   * this is true; without it, a verified manifest is not a fully bound one.
   */
  readonly projectionFullyBound: boolean;
}

/**
 * Verifies fetched manifest bytes against the chain, in the fixed order:
 *   1. H_V1(domain, bytes) must equal manifest_hash, the domain chosen by the profile's
 *      runtime_class on chain: TRUEOPEN_DIFFUSION_MODEL_MANIFEST_V1 for DIFFUSION_STEP_SAMPLE_V1,
 *      TRUEOPEN_MODEL_MANIFEST_V4 otherwise;
 *   2. strict parse and schema validation (V4, or DiffusionModelProfileManifestV1);
 *   3. canonical re-encoding must equal the fetched bytes exactly;
 *   4. the manifest's projection fields must match ProfileState (manifest_uri comes
 *      from the chain, never from the manifest).
 * The hash is checked first, on the raw bytes: parsing or re-canonicalizing before the
 * hash check could make a non-committed body pass.
 */
export function verifyManifestBytes(
  bytes: Uint8Array,
  state: ProfileManifestState,
  registration?: RegistrationCheck,
): VerifiedManifest {
  if (bytes.length > MAX_MANIFEST_BYTES) {
    throw invalid('MANIFEST_TOO_LARGE', `${bytes.length} bytes exceeds ${MAX_MANIFEST_BYTES}`);
  }
  const diffusion = isDiffusionLikeRuntimeClass(state.runtimeClass);
  const got = hash32Text(diffusion ? diffusionModelManifestHash(bytes) : modelManifestHash(bytes));
  if (got !== state.manifestHash) {
    throw invalid('MANIFEST_HASH_MISMATCH', `hash ${got} does not match on-chain manifest_hash ${state.manifestHash}`);
  }

  const manifest = diffusion ? parseDiffusionModelManifestV1(bytes) : parseModelManifestV4(bytes);

  if (!bytesEqual(canonicalJsonBytes(manifest.raw), bytes)) {
    throw invalid('MANIFEST_NOT_CANONICAL', 'bytes are not the canonical JSON encoding of the manifest');
  }

  compareProjection(manifest, state);

  if (registration !== undefined) {
    const projection = projectionFromManifest(manifest, {
      manifestHash: state.manifestHash,
      manifestUri: state.manifestUri,
      registrationFee: registration.registrationFee,
    });
    const digest = hash32Text(
      registrationDigest({
        chainId: registration.chainId,
        chainProjectionHash: chainProjectionHash(projection),
        manifestHash: state.manifestHash,
        profileVersion: state.profileVersion,
        proposerAddress: state.proposerAddress,
      }),
    );
    if (digest !== state.registrationDigest) {
      throw invalid(
        'MANIFEST_PROJECTION_MISMATCH',
        `rebuilt registration digest ${digest} does not match on-chain ${state.registrationDigest || '(empty)'}`,
      );
    }
  }
  return { bytes, manifest, projectionFullyBound: registration !== undefined };
}

function compareProjection(m: ModelManifestV4, s: ProfileManifestState): void {
  const d = m.raw;
  const spec = section(d, 'profile_spec');
  const runtime = section(d, 'runtime_requirements');
  const pricing = section(d, 'pricing_profile');
  const stake = spec['min_stake'] as JsonObject;

  // Element by element, not a joined string: joining on "," makes ["A,B"] and ["A","B"]
  // compare equal, and hides a length or order difference.
  const manifestTypes = spec['task_types'] as readonly string[];
  if (manifestTypes.length !== s.taskTypes.length) {
    throw invalid(
      'MANIFEST_PROJECTION_MISMATCH',
      `task_types length differs: manifest ${manifestTypes.length}, chain ${s.taskTypes.length}`,
    );
  }

  const checks: [string, unknown, unknown][] = [
    ...manifestTypes.map((t, i): [string, unknown, unknown] => [`task_types[${i}]`, t, s.taskTypes[i]]),
    ['model_id', m.modelId, s.modelId],
    ['profile_version', m.profileVersion, s.profileVersion],
    ['previous_profile_version', m.previousProfileVersion, s.previousProfileVersion],
    ['tokenizer_hash', section(d, 'artifacts')['tokenizer_hash'], s.tokenizerHash],
    ['schema_hash', spec['schema_hash'], s.schemaHash],
    ['runtime_class', runtime['runtime_class'], s.runtimeClass],
    ['required_top_k', runtime['required_top_k'], s.requiredTopK],
    ['generation_type', spec['generation_type'], s.generationType],
    ['resource_tier', spec['resource_tier'], s.resourceTier],
    ['min_stake', stake['amount'], s.minStake],
    ['challenge_open_window_blocks', spec['challenge_open_window_blocks'], s.challengeOpenWindowBlocks],
    ['pricing_profile.initial_output_price', pricing['initial_output_price'], s.pricing.initialOutputPrice],
    ['pricing_profile.min_order_value', pricing['min_order_value'], s.pricing.minOrderValue],
    ['pricing_profile.verify_ratio_bps', pricing['verify_ratio_bps'], s.pricing.verifyRatioBps],
  ];
  if (isDiffusionManifest(m) && s.registrationHash) checks.push(['ivc_registry.model_id', m.ivcRegistry.modelId, s.registrationHash]);
  for (const [name, fromManifest, onChain] of checks) {
    if (fromManifest !== onChain) {
      throw invalid(
        'MANIFEST_PROJECTION_MISMATCH',
        `${name} differs: manifest ${String(fromManifest)}, chain ${String(onChain)}`,
      );
    }
  }
}
