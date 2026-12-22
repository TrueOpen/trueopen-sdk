import { sha256 } from '../codec/hash';
import { hash32Text, isHash32Text } from '../codec/hash32';
import { TrueOpenError } from '../errors/errors';
import { isPublicAddress, parseIpv4 } from '../manifest/address-policy';
import type { HostResolver } from '../manifest/node-fetcher';
import {
  NEXUS_ENDPOINT_ADDRESS_FORBIDDEN,
  insecureHttpAllowedByEnv,
  resolveAllowPrivateAddresses,
  tlsPubkeyHashRequiredByEnv,
} from '../transport/nexus-tls';
import { BUILDER_DESCRIPTOR_SCHEMA_V1, nexusGrpcEndpoint, nexusHttpBaseUri } from '../types/hub';
import type { BuilderDescriptorDoc, BuilderEndpoint } from '../types/hub';
import type { HubReader } from '../transport/hub-reader';

/** Fetches the raw bytes of the off-chain descriptor document (for byte-for-byte hash verification). The runtime implementation is injected by the caller. */
export type DescriptorDocFetch = (url: string) => Promise<Uint8Array>;

const dec = new TextDecoder();

/**
 * Verify the descriptor document bytes match the on-chain commitment (sha256(bytes) == descriptorHash)
 * before parsing. A hash mismatch throws (an integrity invariant); a missing schema / service_endpoint
 * also throws.
 */
export function verifyAndParseBuilderDescriptor(bytes: Uint8Array, descriptorHashHex: string): BuilderDescriptorDoc {
  const got = hash32Text(sha256(bytes));
  const want = descriptorHashHex;
  if (got !== want) {
    throw new TrueOpenError('CHAIN_REJECT', 'DESCRIPTOR_HASH_MISMATCH', `builder descriptor hash mismatch: got ${got}, want ${want}`);
  }
  let doc: unknown;
  try {
    doc = JSON.parse(dec.decode(bytes));
  } catch (e) {
    throw new TrueOpenError('CHAIN_REJECT', 'DESCRIPTOR_MALFORMED', 'builder descriptor is not valid JSON', { cause: e });
  }
  if (typeof doc !== 'object' || doc === null) {
    throw new TrueOpenError('CHAIN_REJECT', 'DESCRIPTOR_MALFORMED', 'builder descriptor is not an object');
  }
  const o = doc as Record<string, unknown>;
  const schemaVersion = strField(o, 'schema_version');
  if (schemaVersion !== BUILDER_DESCRIPTOR_SCHEMA_V1) {
    throw new TrueOpenError('CHAIN_REJECT', 'DESCRIPTOR_SCHEMA_UNSUPPORTED', `unsupported builder descriptor schema: ${schemaVersion}`);
  }
  const serviceEndpoint = strField(o, 'service_endpoint');
  if (serviceEndpoint === '') {
    throw new TrueOpenError('CHAIN_REJECT', 'DESCRIPTOR_MALFORMED', 'builder descriptor missing service_endpoint');
  }
  return {
    schemaVersion,
    builderAddress: strField(o, 'builder_address'),
    serviceEndpoint,
    moniker: optStr(o, 'moniker'),
    p2pHint: optStr(o, 'p2p_hint'),
  };
}

export interface ResolveBuilderEndpointsOptions {
  /** Participant type enum name, defaults to PARTICIPANT_TYPE_BUILDER. */
  readonly participantType?: string;
  /**
   * Custom DNS resolver returning all IP literals for a hostname.
   * Defaults to the Node system resolver (`dns.lookup` with `{ all: true, verbatim: true }`).
   */
  readonly resolve?: HostResolver;
  /**
   * Allow non-public endpoint addresses (loopback, RFC 1918 private ranges, link-local, CGNAT,
   * unique-local). Off by default: discovered Builder endpoints must resolve exclusively to public
   * unicast addresses. Enable only for local development or loopback test fixtures (or via
   * `TRUEOPEN_ALLOW_PRIVATE_ADDRESSES=1` when omitted; explicit `false`, `strictTlsPinning: true`,
   * or `NEXUS_TLS_PUBKEY_HASH_REQUIRED=1` always enforces public unicast addresses).
   */
  readonly allowPrivateAddresses?: boolean;
  /**
   * Allow discovered `https://` / `grpcs://` Builder endpoints that omit an on-chain
   * `tls_pubkey_hash`. Off by default, and still rejected when `NEXUS_TLS_PUBKEY_HASH_REQUIRED=1`
   * or `strictTlsPinning: true` is active.
   */
  readonly allowUnpinnedBuilderTls?: boolean;
  /**
   * Production strict TLS pinning switch: unconditionally require a valid `tls_pubkey_hash` on
   * every discovered endpoint, overriding `allowUnpinnedBuilderTls`.
   */
  readonly strictTlsPinning?: boolean;
  /**
   * Allow plaintext `http://` / `grpc://` discovered endpoints (localnet only). Off by default
   * unless `TRUEOPEN_ALLOW_INSECURE_HTTP=1` is set, and always rejected under strict TLS pinning.
   */
  readonly allowInsecureHttp?: boolean;
}

export interface ResolveBuilderEndpointsResult {
  readonly endpoints: BuilderEndpoint[];
  /** Per-builder resolution errors (network/verification); does not block the rest of the builders. */
  readonly errors: { readonly builderAddress: string; readonly error: unknown }[];
}

const defaultHostResolver: HostResolver = async (hostname) => {
  const { lookup } = await import('node:dns/promises');
  return (await lookup(hostname, { all: true, verbatim: true })).map((entry) => entry.address);
};

function isLocalHostname(host: string): boolean {
  const lower = host.trim().toLowerCase().replace(/\.$/, '');
  return lower === 'localhost' || lower.endsWith('.localhost');
}

async function validateDiscoveredBuilderEndpoint(
  address: string,
  uri: string,
  rawTlsPubkeyHash: string,
  opts: ResolveBuilderEndpointsOptions | undefined,
): Promise<string> {
  const baseUrl = nexusHttpBaseUri(uri);
  const strictRequired = opts?.strictTlsPinning === true || tlsPubkeyHashRequiredByEnv();
  const pin = rawTlsPubkeyHash.trim();

  if (baseUrl.startsWith('https://')) {
    if (pin !== '') {
      if (!isHash32Text(pin)) {
        throw new TrueOpenError(
          'CHAIN_REJECT',
          'NEXUS_TLS_PUBKEY_HASH_MALFORMED',
          `builder ${address} endpoint ${baseUrl} carries malformed tls_pubkey_hash ${JSON.stringify(rawTlsPubkeyHash)}`,
        );
      }
    } else if (strictRequired || opts?.allowUnpinnedBuilderTls !== true) {
      throw new TrueOpenError(
        'CHAIN_REJECT',
        'NEXUS_TLS_PUBKEY_HASH_REQUIRED',
        `builder ${address} endpoint ${baseUrl} carries no tls_pubkey_hash; discovered https endpoints require a pinned certificate fingerprint`,
      );
    }
  } else if (baseUrl.startsWith('http://')) {
    if (strictRequired || (opts?.allowInsecureHttp !== true && !insecureHttpAllowedByEnv())) {
      throw new TrueOpenError(
        'CHAIN_REJECT',
        'NEXUS_INSECURE_HTTP_REFUSED',
        `builder ${address} endpoint ${baseUrl} uses plaintext http; refusing discovered endpoint`,
      );
    }
    if (pin !== '' && !isHash32Text(pin)) {
      throw new TrueOpenError(
        'CHAIN_REJECT',
        'NEXUS_TLS_PUBKEY_HASH_MALFORMED',
        `builder ${address} endpoint ${baseUrl} carries malformed tls_pubkey_hash ${JSON.stringify(rawTlsPubkeyHash)}`,
      );
    }
  } else {
    throw new TrueOpenError(
      'CHAIN_REJECT',
      'NEXUS_ENDPOINT_SCHEME_UNSUPPORTED',
      `builder ${address} endpoint ${JSON.stringify(uri)} is not an http(s) or grpc(s) uri`,
    );
  }

  let parsed: URL;
  try {
    parsed = new URL(baseUrl);
  } catch (cause) {
    throw new TrueOpenError(
      'CHAIN_REJECT',
      'NEXUS_ENDPOINT_MALFORMED',
      `builder ${address} endpoint ${JSON.stringify(uri)} is not a valid URL`,
      { cause },
    );
  }
  const host = parsed.hostname.replace(/^\[(.*)\]$/, '$1');
  if (host === '') {
    throw new TrueOpenError(
      'CHAIN_REJECT',
      'NEXUS_ENDPOINT_MALFORMED',
      `builder ${address} endpoint ${JSON.stringify(uri)} has an empty hostname`,
    );
  }

  const allowPrivate = resolveAllowPrivateAddresses(opts);
  if (!allowPrivate) {
    if (isLocalHostname(host)) {
      throw new TrueOpenError(
        'CHAIN_REJECT',
        NEXUS_ENDPOINT_ADDRESS_FORBIDDEN,
        `builder ${address} endpoint host ${host} is not a public unicast address`,
      );
    }
    if (parseIpv4(host) !== undefined || host.includes(':')) {
      if (!isPublicAddress(host)) {
        throw new TrueOpenError(
          'CHAIN_REJECT',
          NEXUS_ENDPOINT_ADDRESS_FORBIDDEN,
          `builder ${address} endpoint address ${host} is not a public unicast address`,
        );
      }
    } else {
      const resolve = opts?.resolve ?? defaultHostResolver;
      const addresses = await resolve(host);
      if (addresses.length === 0) {
        throw new TrueOpenError(
          'CHAIN_REJECT',
          'NEXUS_ENDPOINT_DNS_EMPTY',
          `builder ${address} endpoint host ${host} resolved to no IP addresses`,
        );
      }
      const nonPublic = addresses.find((ip) => !isPublicAddress(ip));
      if (nonPublic !== undefined) {
        throw new TrueOpenError(
          'CHAIN_REJECT',
          NEXUS_ENDPOINT_ADDRESS_FORBIDDEN,
          `builder ${address} endpoint host ${host} resolved to non-public address ${nonPublic}`,
        );
      }
    }
  }

  return pin;
}

/**
 * Discover nexus/builder endpoints from the chain (since #41, endpoints are inlined
 * directly on-chain instead of going through a well-known document):
 *   getActiveBuilderSet -> getServiceDescriptor per member -> read and validate the inlined NEXUS_GRPC uri.
 * Best-effort per builder: a single failure is recorded in errors without affecting the rest.
 */
export async function resolveBuilderEndpoints(
  reader: HubReader,
  opts?: ResolveBuilderEndpointsOptions,
): Promise<ResolveBuilderEndpointsResult> {
  const endpoints: BuilderEndpoint[] = [];
  const errors: { builderAddress: string; error: unknown }[] = [];

  const snapshot = await reader.getActiveBuilderSet();
  const addrs = snapshot.builders.split(',').map((a) => a.trim()).filter((a) => a !== '');
  for (const address of addrs) {
    try {
      const ref = await reader.getServiceDescriptor(address, opts?.participantType);
      const endpoint = nexusGrpcEndpoint(ref);
      if (!endpoint || endpoint.uri === '') {
        throw new TrueOpenError('CHAIN_REJECT', 'DESCRIPTOR_NO_NEXUS_ENDPOINT', `builder ${address} has no NEXUS_GRPC endpoint`);
      }
      const validatedPin = await validateDiscoveredBuilderEndpoint(
        address,
        endpoint.uri,
        endpoint.tlsPubkeyHash ?? '',
        opts,
      );
      endpoints.push({
        builderAddress: address,
        serviceEndpoint: endpoint.uri,
        tlsPubkeyHash: validatedPin,
        descriptorHash: ref.descriptorHash,
        descriptorVersion: ref.descriptorVersion,
      });
    } catch (error) {
      errors.push({ builderAddress: address, error });
    }
  }
  return { endpoints, errors };
}

function strField(o: Record<string, unknown>, key: string): string {
  const v = o[key];
  if (typeof v !== 'string') {
    throw new TrueOpenError('CHAIN_REJECT', 'DESCRIPTOR_MALFORMED', `builder descriptor field ${key} must be string`);
  }
  return v;
}

function optStr(o: Record<string, unknown>, key: string): string {
  const v = o[key];
  return typeof v === 'string' ? v : '';
}
