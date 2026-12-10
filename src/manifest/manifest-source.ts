import { TrueOpenError } from '../errors/errors';
import { isHash32Text } from '../codec/hash32';
import { parseManifestUri, DEFAULT_MAX_MANIFEST_URI_BYTES } from './manifest-uri';
import { MAX_MANIFEST_BYTES, verifyManifestBytes } from './model-manifest';
import type { DiffusionModelManifestV1, ProfileManifestState, RegistrationCheck, VerifiedManifest } from './model-manifest';
import { sha256 } from '../codec/hash';
import { hash32Text } from '../codec/hash32';
import { imgvidModelForRegistration } from '../imgvid/assemble';
import type { ImgvidRegisteredModel } from '../imgvid/assemble';
import { speechModelForRegistration, transcribeModelForRegistration } from '../imgvid/speech';
import type { SpeechRegisteredModel, TranscribeRegisteredModel } from '../imgvid/speech';

/** Bounds every fetcher must enforce. maxBytes counts decompressed bytes. */
export interface ManifestFetchLimits {
  readonly maxBytes: number;
  readonly timeoutMs: number;
}

/**
 * Fetches one URL and returns the body, or throws. The fetcher used for the
 * chain-provided manifest_uri talks to an address chosen by whoever registered the
 * profile, so it must enforce the downloader obligations (address policy, pinned
 * connection, redirect and size limits); see createNodeManifestFetcher in
 * "trueopen-sdk/node".
 */
export type ManifestFetcher = (url: string, limits: ManifestFetchLimits) => Promise<Uint8Array>;

/** A cache of verified manifest bodies keyed by manifest_hash (`0x` + 64 lowercase hex). */
export interface ManifestCache {
  get(manifestHash: string): Uint8Array | undefined | Promise<Uint8Array | undefined>;
  set(manifestHash: string, bytes: Uint8Array): void | Promise<void>;
}

/** Default byte budget: 16 manifests at the protocol maximum. */
const DEFAULT_MAX_CACHE_BYTES = 16 * MAX_MANIFEST_BYTES;

/**
 * In-memory ManifestCache, evicting the oldest entry first. Both caps matter: entries
 * alone would allow maxEntries * MAX_MANIFEST_BYTES (256 MiB at the defaults), and a byte
 * budget alone would allow unbounded bookkeeping for tiny manifests.
 */
export class MemoryManifestCache implements ManifestCache {
  private readonly entries = new Map<string, Uint8Array>();
  private bytes = 0;

  constructor(
    private readonly maxEntries = 64,
    private readonly maxBytes = DEFAULT_MAX_CACHE_BYTES,
  ) {}

  get(manifestHash: string): Uint8Array | undefined {
    return this.entries.get(manifestHash);
  }

  set(manifestHash: string, bytes: Uint8Array): void {
    const previous = this.entries.get(manifestHash);
    if (previous !== undefined) this.bytes -= previous.length;
    this.entries.delete(manifestHash);
    // A single entry above the budget would evict everything and still not fit.
    if (bytes.length > this.maxBytes) return;
    this.entries.set(manifestHash, bytes);
    this.bytes += bytes.length;
    while (this.entries.size > this.maxEntries || this.bytes > this.maxBytes) {
      const oldest = this.entries.keys().next().value as string;
      this.bytes -= this.entries.get(oldest)!.length;
      this.entries.delete(oldest);
    }
  }
}

/** Reads the on-chain state a manifest is verified against (HubReader implements it). */
export interface ProfileManifestReader {
  getProfileManifestState(modelId: string, profileVersion: bigint): Promise<ProfileManifestState>;
}

export interface ManifestSourceOptions {
  readonly reader: ProfileManifestReader;
  /**
   * Fetcher for the chain-provided https manifest_uri. Must be SSRF-safe. Without it
   * the manifest_uri step is skipped, which is the expected setup in a browser.
   */
  readonly fetcher?: ManifestFetcher;
  /**
   * Operator-configured mirrors that serve the same bytes by manifest_hash, as URL
   * templates containing "{manifest_hash}" (the Hash32 text, `0x` + 64 lowercase hex), for example
   * "https://mirror.example/manifests/{manifest_hash}.json". Tried in order after
   * manifest_uri. Every body is verified the same way, so a mirror is trusted for
   * availability only.
   */
  readonly mirrors?: readonly string[];
  /**
   * Base URL of a local or trusted IPFS gateway, for example "http://127.0.0.1:8080".
   * ipfs:// manifest URIs are fetched only through it, as `${gateway}/ipfs/${cid}${path}`.
   */
  readonly ipfsGateway?: string;
  /**
   * Fetcher for mirrors and the IPFS gateway (operator-configured, so no address policy).
   * Defaults to boundedWebFetch over globalThis.fetch.
   */
  readonly trustedFetcher?: ManifestFetcher;
  /** Defaults to a MemoryManifestCache. Cached bodies are re-verified on every read. */
  readonly cache?: ManifestCache;
  /** ModelParamsV1.max_manifest_uri_bytes; defaults to 2048. */
  readonly maxManifestUriBytes?: number;
  /** Total time budget per source fetch; defaults to 20 s. */
  readonly timeoutMs?: number;
  /** Optional full-projection check through ProfileState.registration_digest. */
  readonly registration?: RegistrationCheck;
}

export type ManifestSourceKind = 'cache' | 'manifest_uri' | 'registry_uri' | 'mirror';

/** One source that was tried and did not produce a verified manifest. */
export interface ManifestAttempt {
  readonly source: ManifestSourceKind;
  readonly url?: string;
  readonly code: string;
  readonly message: string;
}

export interface ManifestFetchResult extends VerifiedManifest {
  readonly state: ProfileManifestState;
  readonly source: ManifestSourceKind;
  readonly url?: string;
  /** Sources tried before the one that succeeded. */
  readonly attempts: readonly ManifestAttempt[];
}

/** A step checker registry fetched for a diffusion manifest and checked against it. */
export interface IvcRegistryFetchResult {
  /** The registry file's exact bytes; their SHA-256 is the manifest's registry_sha256. */
  readonly bytes: Uint8Array;
  /** The parsed registry, as imgvidModelForRegistration / assembleImgvidRequest take it. */
  readonly registryJson: unknown;
  /** The entry the profile pins: its recomputed model id is the manifest's ivc_registry.model_id. */
  readonly model: ImgvidRegisteredModel;
  readonly source: ManifestSourceKind;
  readonly url?: string;
  readonly attempts: readonly ManifestAttempt[];
}

/** A step checker registry fetched for a speech profile's manifest and checked against it. */
export type SpeechRegistryFetchResult = Omit<IvcRegistryFetchResult, 'model'> & { readonly model: SpeechRegisteredModel };

/** A step checker registry fetched for a SPEECH_TRANSCRIBE_V1 profile's manifest and checked against it. */
export type TranscribeRegistryFetchResult = Omit<IvcRegistryFetchResult, 'model'> & { readonly model: TranscribeRegisteredModel };

const DEFAULT_TIMEOUT_MS = 20_000;
const HASH_PLACEHOLDER = '{manifest_hash}';

/** Substitutes every placeholder. Validation and URL construction must agree on this. */
function fillHash(template: string, manifestHash: string): string {
  return template.split(HASH_PLACEHOLDER).join(manifestHash);
}

function configError(message: string): TrueOpenError {
  return new TrueOpenError('SDK_LOCAL', 'MANIFEST_SOURCE_MISCONFIGURED', `manifest source: ${message}`);
}

function httpBaseUrl(what: string, value: string): URL {
  let url: URL;
  try {
    // Substitute a well-formed hash so validation sees the shape the fetch will use.
    url = new URL(fillHash(value, `0x${'0'.repeat(64)}`));
  } catch {
    throw configError(`${what} ${JSON.stringify(value)} is not a URL`);
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') throw configError(`${what} must be http(s)`);
  return url;
}

/**
 * Turns the chain's manifest_hash into verified manifest bytes.
 *
 * Fetch order: local cache, then ProfileState.manifest_uri, then mirrors. Every source
 * is verified the same way (hash, strict parse, canonical bytes, projection); a failure
 * moves on to the next source. manifest_uri is a hint, never a trust source.
 */
export class ManifestSource {
  private readonly opts: ManifestSourceOptions;
  private readonly cache: ManifestCache;
  private readonly trustedFetcher: ManifestFetcher;
  private readonly limits: ManifestFetchLimits;

  constructor(opts: ManifestSourceOptions) {
    const mirrors = opts.mirrors ?? [];
    if (opts.fetcher === undefined && mirrors.length === 0 && opts.ipfsGateway === undefined) {
      throw configError(
        'no network source: pass an SSRF-safe fetcher (Node: createNodeManifestSource from "trueopen-sdk/node"), ' +
          'or configure at least one mirror or IPFS gateway',
      );
    }
    for (const m of mirrors) {
      if (!m.includes(HASH_PLACEHOLDER)) throw configError(`mirror ${JSON.stringify(m)} must contain ${HASH_PLACEHOLDER}`);
      httpBaseUrl('mirror', m);
    }
    if (opts.ipfsGateway !== undefined) httpBaseUrl('ipfsGateway', opts.ipfsGateway);
    this.opts = opts;
    this.cache = opts.cache ?? new MemoryManifestCache();
    this.trustedFetcher = opts.trustedFetcher ?? boundedWebFetch;
    this.limits = { maxBytes: MAX_MANIFEST_BYTES, timeoutMs: opts.timeoutMs ?? DEFAULT_TIMEOUT_MS };
  }

  /** Reads ProfileState (manifest_hash, manifest_uri, projection fields) and fetches the verified manifest. */
  async fetchManifest(modelId: string, profileVersion: bigint): Promise<ManifestFetchResult> {
    const state = await this.opts.reader.getProfileManifestState(modelId, profileVersion);
    return this.fetchForState(state);
  }

  /** Same as fetchManifest, for a ProfileState the caller already holds. */
  async fetchForState(state: ProfileManifestState): Promise<ManifestFetchResult> {
    if (!isHash32Text(state.manifestHash)) {
      throw new TrueOpenError('DATA', 'MANIFEST_NOT_REGISTERED', 'profile has no canonical manifest_hash');
    }
    const attempts: ManifestAttempt[] = [];
    const verify = (bytes: Uint8Array): VerifiedManifest => verifyManifestBytes(bytes, state, this.opts.registration);

    // 1. Local cache, keyed by manifest_hash. Re-verified like any other source.
    const cached = await this.cache.get(state.manifestHash);
    if (cached !== undefined) {
      try {
        return { ...verify(cached), state, source: 'cache', attempts };
      } catch (e) {
        attempts.push(attempt('cache', undefined, e));
      }
    }

    // 2. manifest_uri, then 3. mirrors.
    for (const candidate of this.networkCandidates(state.manifestUri, 'manifest_uri', state.manifestHash, attempts)) {
      try {
        const bytes = await candidate.fetch(candidate.url, this.limits);
        const verified = verify(bytes);
        await this.cache.set(state.manifestHash, verified.bytes);
        return { ...verified, state, source: candidate.source, url: candidate.url, attempts };
      } catch (e) {
        attempts.push(attempt(candidate.source, candidate.url, e));
      }
    }

    throw new TrueOpenError(
      'DATA',
      'MANIFEST_UNAVAILABLE',
      `no source produced a manifest matching ${state.manifestHash}: ` +
        attempts.map((a) => `${a.source}${a.url !== undefined ? ` ${a.url}` : ''}: ${a.code}`).join('; '),
      { retriable: true, cause: attempts },
    );
  }

  /**
   * Fetches the step checker registry a verified diffusion manifest names (`ivc_registry`), with
   * the same downloader obligations and the same 4 MiB bound as the manifest
   * (docs/MANIFEST_RETRIEVAL_V1.md): cache, then `registry_uri` (https through the SSRF-safe
   * fetcher, ipfs through the gateway), then the mirrors with `{manifest_hash}` replaced by
   * `registry_sha256`. A body is accepted only when its SHA-256 equals `registry_sha256` and the
   * named entry's recomputed model id equals `ivc_registry.model_id` (and so the profile's
   * registration_hash).
   */
  async fetchIvcRegistry(manifest: DiffusionModelManifestV1): Promise<IvcRegistryFetchResult> {
    return this.fetchRegistryEntry(manifest, (registryJson, modelId) => {
      const model = imgvidModelForRegistration(registryJson, modelId);
      return { model, name: model.name, envClassId: model.registry.envClassId };
    });
  }

  /**
   * fetchIvcRegistry for a speech profile (wire docs/ANCHOR_SPEECH_GENERATION_V1.md §2): the same
   * sources and checks, with the pinned entry read as a `kind: "speech"` entry.
   */
  async fetchSpeechRegistry(manifest: DiffusionModelManifestV1): Promise<SpeechRegistryFetchResult> {
    return this.fetchRegistryEntry(manifest, (registryJson, modelId) => {
      const model = speechModelForRegistration(registryJson, modelId);
      return { model, name: model.name, envClassId: model.envClassId };
    });
  }

  /**
   * fetchIvcRegistry for a SPEECH_TRANSCRIBE_V1 profile (`speech.input: "speech-transcribe-v1"`):
   * the same sources and SHA-256 / model_id checks, reading the pinned ASR entry and its chunk tiers.
   */
  async fetchTranscribeRegistry(manifest: DiffusionModelManifestV1): Promise<TranscribeRegistryFetchResult> {
    return this.fetchRegistryEntry(manifest, (registryJson, modelId) => {
      const model = transcribeModelForRegistration(registryJson, modelId);
      return { model, name: model.name, envClassId: model.envClassId };
    });
  }

  private async fetchRegistryEntry<M>(
    manifest: DiffusionModelManifestV1,
    pick: (registryJson: unknown, modelId: string) => { model: M; name: string; envClassId: string },
  ): Promise<Omit<IvcRegistryFetchResult, 'model'> & { readonly model: M }> {
    const ref = manifest.ivcRegistry;
    const attempts: ManifestAttempt[] = [];
    const verify = (bytes: Uint8Array): { registryJson: unknown; model: M } => {
      const got = hash32Text(sha256(bytes));
      if (got !== ref.registrySha256) {
        throw new TrueOpenError('DATA', 'IVC_REGISTRY_HASH_MISMATCH', `step checker registry: hash ${got} does not match registry_sha256 ${ref.registrySha256}`);
      }
      let registryJson: unknown;
      try {
        registryJson = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
      } catch {
        throw new TrueOpenError('DATA', 'IVC_REGISTRY_INVALID', 'step checker registry: not UTF-8 JSON');
      }
      const { model, name, envClassId } = pick(registryJson, ref.modelId);
      if (name !== ref.entry || envClassId !== ref.envClassId) {
        throw new TrueOpenError('DATA', 'IVC_REGISTRY_INVALID',
          `step checker registry: model id ${ref.modelId} is entry ${name} of class ${envClassId}, the manifest names ${ref.entry} of ${ref.envClassId}`);
      }
      return { registryJson, model };
    };

    const cached = await this.cache.get(ref.registrySha256);
    if (cached !== undefined) {
      try {
        return { bytes: cached, ...verify(cached), source: 'cache', attempts };
      } catch (e) {
        attempts.push(attempt('cache', undefined, e));
      }
    }
    for (const candidate of this.networkCandidates(ref.registryUri, 'registry_uri', ref.registrySha256, attempts)) {
      try {
        const bytes = await candidate.fetch(candidate.url, this.limits);
        const verified = verify(bytes);
        await this.cache.set(ref.registrySha256, bytes);
        return { bytes, ...verified, source: candidate.source, url: candidate.url, attempts };
      } catch (e) {
        attempts.push(attempt(candidate.source, candidate.url, e));
      }
    }
    throw new TrueOpenError(
      'DATA',
      'IVC_REGISTRY_UNAVAILABLE',
      `no source produced a step checker registry matching ${ref.registrySha256}: ` +
        attempts.map((a) => `${a.source}${a.url !== undefined ? ` ${a.url}` : ''}: ${a.code}`).join('; '),
      { retriable: true, cause: attempts },
    );
  }

  /** The network sources of one file: its URI (https or ipfs), then the mirrors by `hash`. */
  private networkCandidates(
    uriText: string,
    kind: ManifestSourceKind,
    hash: string,
    attempts: ManifestAttempt[],
  ): { source: ManifestSourceKind; url: string; fetch: ManifestFetcher }[] {
    const out: { source: ManifestSourceKind; url: string; fetch: ManifestFetcher }[] = [];
    if (uriText !== '') {
      try {
        const uri = parseManifestUri(uriText, this.opts.maxManifestUriBytes ?? DEFAULT_MAX_MANIFEST_URI_BYTES);
        if (uri.scheme === 'https') {
          if (this.opts.fetcher !== undefined) out.push({ source: kind, url: uri.uri, fetch: this.opts.fetcher });
          else attempts.push(skipped(kind, uri.uri, `no SSRF-safe fetcher configured for ${kind}`));
        } else if (this.opts.ipfsGateway !== undefined) {
          out.push({ source: kind, url: gatewayUrl(this.opts.ipfsGateway, uri.cid, uri.path), fetch: this.trustedFetcher });
        } else {
          attempts.push(skipped(kind, uri.uri, `ipfs:// ${kind} needs a configured IPFS gateway`));
        }
      } catch (e) {
        attempts.push(attempt(kind, uriText, e));
      }
    }
    for (const m of this.opts.mirrors ?? []) {
      out.push({ source: 'mirror', url: fillHash(m, hash), fetch: this.trustedFetcher });
    }
    return out;
  }
}

/**
 * `${gateway}/ipfs/${cid}${path}`, resolved through the URL parser and then checked to
 * still sit under `/ipfs/${cid}`. parseManifestUri already refuses dot segments; this is
 * the second lock, so a regression there cannot turn a chain-provided path into a request
 * for an arbitrary path on the operator's gateway.
 */
function gatewayUrl(gateway: string, cid: string, path: string): string {
  const prefix = `${gateway.replace(/\/+$/, '')}/ipfs/${cid}`;
  const url = new URL(`${prefix}${path}`).href;
  if (url !== prefix && !url.startsWith(`${prefix}/`)) {
    throw new TrueOpenError(
      'SDK_LOCAL',
      'MANIFEST_URI_INVALID',
      `manifest_uri: ipfs path escapes the gateway prefix ${prefix}`,
    );
  }
  return url;
}

function attempt(source: ManifestSourceKind, url: string | undefined, e: unknown): ManifestAttempt {
  const code = e instanceof TrueOpenError ? e.code : 'MANIFEST_FETCH_FAILED';
  const message = e instanceof Error ? e.message : String(e);
  return url !== undefined ? { source, url, code, message } : { source, code, message };
}

function skipped(source: ManifestSourceKind, url: string, message: string): ManifestAttempt {
  return { source, url, code: 'MANIFEST_URI_SKIPPED', message };
}

function fetchError(code: string, message: string, retriable = true): TrueOpenError {
  return new TrueOpenError('DATA', code, `manifest fetch: ${message}`, { retriable });
}

/**
 * A ManifestFetcher over the platform fetch (browsers, Deno, Node 18+), for
 * operator-configured sources only: it cannot pin or vet the connected address.
 * Enforces the time budget, rejects a declared Content-Length above the cap before
 * reading, and aborts once the bytes read (already decompressed by the platform)
 * exceed it.
 */
export async function boundedWebFetch(url: string, limits: ManifestFetchLimits): Promise<Uint8Array> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), limits.timeoutMs);
  try {
    const res = await globalThis.fetch(url, { signal: controller.signal, redirect: 'follow' });
    if (!res.ok) throw fetchError('MANIFEST_FETCH_HTTP_STATUS', `HTTP ${res.status}`, res.status >= 500);
    const declared = res.headers.get('content-length');
    if (declared !== null && /^[0-9]+$/.test(declared) && Number(declared) > limits.maxBytes) {
      throw fetchError('MANIFEST_TOO_LARGE', `Content-Length ${declared} exceeds ${limits.maxBytes}`, false);
    }
    if (res.body === null) return new Uint8Array(0);
    return await readBounded(res.body.getReader(), limits.maxBytes);
  } catch (e) {
    if (controller.signal.aborted) throw fetchError('MANIFEST_FETCH_TIMEOUT', `exceeded ${limits.timeoutMs} ms`);
    throw e;
  } finally {
    clearTimeout(timer);
    controller.abort();
  }
}

async function readBounded(reader: ReadableStreamDefaultReader<Uint8Array>, maxBytes: number): Promise<Uint8Array> {
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > maxBytes) {
      await reader.cancel();
      throw fetchError('MANIFEST_TOO_LARGE', `body exceeds ${maxBytes} bytes`, false);
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}
