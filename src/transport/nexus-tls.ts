/**
 * HTTPS connections to the nexus IngressAPI: verify the server certificate against
 * the tls_pubkey_hash recorded in the on-chain descriptor.
 *
 * The Builder's nexus terminates TLS itself with a self-signed certificate; the
 * on-chain ServiceEndpointV1.tls_pubkey_hash is the sha256 of the certificate
 * public key (SubjectPublicKeyInfo DER), registered by the Builder operator
 * alongside the descriptor.
 * The client trusts only this public key -- who issued the certificate doesn't
 * matter -- so instead of CA chain validation we compare the public key hash
 * right after the TLS handshake completes and before any request bytes go out,
 * disconnecting immediately on a mismatch.
 *
 * Only available under the Node runtime (depends on node:https / node:tls).
 */
import { Agent as HttpsAgent, globalAgent as httpsGlobalAgent, request as httpsRequest } from 'node:https';
import type { AgentOptions } from 'node:https';
import { Agent as HttpAgentClass, globalAgent as httpGlobalAgent, request as httpRequest } from 'node:http';
import type { Agent as HttpAgent, IncomingMessage } from 'node:http';
import type { SecureClientSessionOptions } from 'node:http2';
import { connect as tlsConnect } from 'node:tls';
import type { ConnectionOptions, TLSSocket } from 'node:tls';
import { isIP } from 'node:net';
import type { LookupFunction } from 'node:net';
import { lookup as dnsLookup } from 'node:dns/promises';
import { createHash, X509Certificate } from 'node:crypto';
import type { Duplex } from 'node:stream';
import { Code, ConnectError } from '@connectrpc/connect';
import { createConnectTransport, Http2SessionManager } from '@connectrpc/connect-node';
import type { Transport } from '@connectrpc/connect';
import { nexusHttpBaseUri } from '../types/hub';
import { TrueOpenError } from '../errors/errors';
import { isHash32Text } from '../codec/hash32';
import { isPublicAddress, parseIpv4 } from '../manifest/address-policy';
import type { HostResolver } from '../manifest/node-fetcher';

/**
 * Certificate public key hash: sha256(SubjectPublicKeyInfo DER) as a Hash32 in its text
 * form (`0x` + 64 lowercase hex, the spelling the REST tls_pubkey_hash carries), matching
 * the algorithm used on the nexus side.
 *
 * The argument is a tls.PeerCertificate-like object; we take its `raw` (the
 * whole certificate DER), re-parse it, and export the SPKI. We don't use the
 * `pubkey` field -- for EC certificates it gives the raw public key point, not
 * the SPKI.
 */
export function tlsPubkeyHashOfCertificate(cert: { readonly raw?: Buffer | Uint8Array }): string {
  if (!cert.raw || cert.raw.length === 0) {
    throw new TrueOpenError('NEXUS_INGRESS', 'NEXUS_TLS_NO_CERTIFICATE', 'nexus TLS peer presented no certificate');
  }
  const spki = new X509Certificate(Buffer.from(cert.raw)).publicKey.export({ type: 'spki', format: 'der' });
  return `0x${createHash('sha256').update(spki).digest('hex')}`;
}

function requireHash(hash: string): string {
  if (!isHash32Text(hash)) {
    throw new TrueOpenError(
      'SDK_LOCAL',
      'NEXUS_TLS_PUBKEY_HASH_MALFORMED',
      `tls_pubkey_hash must be 0x followed by 64 lowercase hex characters, got ${JSON.stringify(hash)}`,
    );
  }
  return hash;
}

type CreateConnectionCallback = (err: Error | null, stream: Duplex) => void;

/** Error code raised when a nexus endpoint resolves to or specifies a non-public IP address. */
export const NEXUS_ENDPOINT_ADDRESS_FORBIDDEN = 'NEXUS_ENDPOINT_ADDRESS_FORBIDDEN';

const systemResolve: HostResolver = async (hostname) =>
  (await dnsLookup(hostname, { all: true, verbatim: true })).map((entry) => entry.address);

function isLocalHostname(host: string): boolean {
  const lower = host.trim().toLowerCase().replace(/\.$/, '');
  return lower === 'localhost' || lower.endsWith('.localhost');
}

function assertEndpointHostAllowed(baseUrl: string, allowPrivateAddresses: boolean): void {
  let parsed: URL;
  try {
    parsed = new URL(baseUrl);
  } catch (cause) {
    throw new TrueOpenError('SDK_LOCAL', 'NEXUS_ENDPOINT_MALFORMED', `nexus endpoint ${JSON.stringify(baseUrl)} is not a valid URL`, { cause });
  }
  const host = parsed.hostname.replace(/^\[(.*)\]$/, '$1');
  if (host === '') {
    throw new TrueOpenError('SDK_LOCAL', 'NEXUS_ENDPOINT_MALFORMED', `nexus endpoint ${JSON.stringify(baseUrl)} has an empty hostname`);
  }
  if (allowPrivateAddresses) return;
  if (isLocalHostname(host)) {
    throw new TrueOpenError(
      'SDK_LOCAL',
      NEXUS_ENDPOINT_ADDRESS_FORBIDDEN,
      `nexus endpoint host ${host} is not a public unicast address; pass allowPrivateAddresses: true only for local development or loopback tests`,
    );
  }
  if (parseIpv4(host) !== undefined || host.includes(':')) {
    if (!isPublicAddress(host)) {
      throw new TrueOpenError(
        'SDK_LOCAL',
        NEXUS_ENDPOINT_ADDRESS_FORBIDDEN,
        `nexus endpoint address ${host} is not a public unicast address; pass allowPrivateAddresses: true only for local development or loopback tests`,
      );
    }
  }
}

/**
 * Builds a `net.LookupFunction` that resolves `hostname` once per socket connection, validates
 * every returned IP against `isPublicAddress` (unless `allowPrivateAddresses` is enabled), and
 * passes the validated IP literal directly to Node's socket dialer so the runtime performs no
 * second DNS lookup.
 */
export function createEndpointLookup(
  allowPrivateAddresses = false,
  resolve: HostResolver = systemResolve,
): LookupFunction {
  const allowAddress = allowPrivateAddresses ? () => true : isPublicAddress;
  return (hostname, options, callback) => {
    const cleanHost = hostname.replace(/^\[(.*)\]$/, '$1');
    const wantAll = typeof options === 'object' && options !== null && (options as { all?: boolean }).all === true;
    const fail = (err: Error): void => {
      (callback as unknown as (e: Error) => void)(err);
    };
    if (!allowPrivateAddresses && isLocalHostname(cleanHost)) {
      queueMicrotask(() =>
        fail(
          new TrueOpenError(
            'NEXUS_INGRESS',
            NEXUS_ENDPOINT_ADDRESS_FORBIDDEN,
            `nexus endpoint host ${cleanHost} is not a public unicast address; pass allowPrivateAddresses: true only for local development or loopback tests`,
          ),
        ),
      );
      return;
    }
    const lookupPromise =
      parseIpv4(cleanHost) !== undefined || cleanHost.includes(':')
        ? Promise.resolve([cleanHost])
        : resolve(cleanHost);
    lookupPromise.then(
      (addresses) => {
        if (addresses.length === 0) {
          fail(
            new TrueOpenError(
              'NEXUS_INGRESS',
              'NEXUS_ENDPOINT_DNS_EMPTY',
              `nexus endpoint host ${cleanHost} resolved to no addresses`,
              { retriable: true },
            ),
          );
          return;
        }
        const rejected = addresses.find((ip) => !allowAddress(ip));
        if (rejected !== undefined) {
          fail(
            new TrueOpenError(
              'NEXUS_INGRESS',
              NEXUS_ENDPOINT_ADDRESS_FORBIDDEN,
              `nexus endpoint host ${cleanHost} resolved to non-public address ${rejected}; pass allowPrivateAddresses: true only for local development or loopback tests`,
            ),
          );
          return;
        }
        const entries = addresses
          .map((address) => ({ address, family: isIP(address) }))
          .filter((entry) => entry.family === 4 || entry.family === 6);
        if (entries.length === 0) {
          fail(
            new TrueOpenError(
              'NEXUS_INGRESS',
              NEXUS_ENDPOINT_ADDRESS_FORBIDDEN,
              `nexus endpoint host ${cleanHost} resolved to an invalid IP literal`,
            ),
          );
          return;
        }
        if (wantAll) {
          (callback as unknown as (e: null, a: { address: string; family: number }[]) => void)(null, entries);
        } else {
          callback(null, entries[0]!.address, entries[0]!.family);
        }
      },
      (err: unknown) => {
        fail(err instanceof Error ? err : new Error(String(err)));
      },
    );
  };
}

/** Whether `err` (or an error in its cause chain) is a structured `NEXUS_ENDPOINT_ADDRESS_FORBIDDEN` rejection. */
export function isEndpointAddressForbidden(err: unknown): boolean {
  let current: unknown = err;
  for (let depth = 0; depth < 8 && current !== undefined && current !== null; depth += 1) {
    if (current instanceof TrueOpenError && current.code === NEXUS_ENDPOINT_ADDRESS_FORBIDDEN) return true;
    current = (current as { cause?: unknown }).cause;
  }
  return false;
}

const DEFAULT_KEEPALIVE_AGENT_OPTIONS: AgentOptions = {
  keepAlive: true,
  keepAliveMsecs: 30_000,
  maxFreeSockets: 64,
  scheduling: 'lifo',
};

interface PreconnectedSocketEntry {
  readonly key: string;
  readonly socket: TLSSocket;
  readonly cleanup: () => void;
}

class PreconnectedSocketQueue {
  private readonly items: PreconnectedSocketEntry[] = [];

  offer(host: string, port: number, socket: TLSSocket): void {
    if (socket.destroyed || !socket.writable) {
      socket.destroy();
      return;
    }
    const key = `${host}:${port}`;
    const remove = (): void => {
      const idx = this.items.indexOf(entry);
      if (idx >= 0) this.items.splice(idx, 1);
    };
    const onCloseOrErr = (): void => {
      remove();
      socket.destroy();
    };
    socket.once('close', onCloseOrErr);
    socket.once('error', onCloseOrErr);
    socket.unref();
    const entry: PreconnectedSocketEntry = {
      key,
      socket,
      cleanup: () => {
        socket.removeListener('close', onCloseOrErr);
        socket.removeListener('error', onCloseOrErr);
        socket.ref();
      },
    };
    this.items.push(entry);
  }

  take(host: string, port: number): TLSSocket | undefined {
    const key = `${host}:${port}`;
    for (let i = 0; i < this.items.length; i += 1) {
      const entry = this.items[i]!;
      if (entry.key !== key) continue;
      this.items.splice(i, 1);
      entry.cleanup();
      if (!entry.socket.destroyed && entry.socket.writable) {
        return entry.socket;
      }
      entry.socket.destroy();
    }
    return undefined;
  }

  destroyAll(): void {
    while (this.items.length > 0) {
      const entry = this.items.pop()!;
      entry.cleanup();
      entry.socket.destroy();
    }
  }
}

/**
 * An https Agent that trusts only the on-chain public key hash.
 *
 * CA chain validation is disabled during the handshake (a self-signed
 * certificate wouldn't pass it anyway); the public key hash is compared after
 * secureConnect and before the socket is handed to the http layer. On a
 * mismatch the connection is destroyed and NEXUS_TLS_PUBKEY_MISMATCH is
 * thrown -- not a single byte of the request is sent. Reused keep-alive
 * connections have already been checked.
 */
export interface PinnedHttpsAgentOptions extends AgentOptions {
  /**
   * Allow connecting to non-public IP addresses (loopback, RFC 1918 private networks, link-local,
   * CGNAT, unique-local). Off by default unless `TRUEOPEN_ALLOW_PRIVATE_ADDRESSES=1` is set;
   * an explicit `false`, `strictTlsPinning: true`, or `NEXUS_TLS_PUBKEY_HASH_REQUIRED=1` always
   * enforces `isPublicAddress`.
   */
  readonly allowPrivateAddresses?: boolean;
  /** Production strict TLS pinning switch; also forces public unicast endpoint validation. */
  readonly strictTlsPinning?: boolean;
  /** Custom DNS resolver used by the socket lookup (injectable for deterministic tests). */
  readonly resolve?: HostResolver;
}

export class PinnedHttpsAgent extends HttpsAgent {
  readonly expectedHash: string;
  private readonly preconnected = new PreconnectedSocketQueue();
  private readonly defaultLookup: LookupFunction;

  constructor(expectedHash: string, options?: PinnedHttpsAgentOptions) {
    const { allowPrivateAddresses, strictTlsPinning, resolve, ...agentOptions } = options ?? {};
    const allowPrivate = resolveAllowPrivateAddresses({
      ...(allowPrivateAddresses !== undefined ? { allowPrivateAddresses } : {}),
      ...(strictTlsPinning !== undefined ? { strictTlsPinning } : {}),
    });
    const defaultLookup = agentOptions.lookup ?? createEndpointLookup(allowPrivate, resolve);
    super({ keepAlive: true, ...agentOptions, lookup: defaultLookup });
    this.expectedHash = requireHash(expectedHash);
    this.defaultLookup = defaultLookup;
  }

  /** Hands an already-verified TLS 1.1 socket (from an ALPN probe) into this agent for 0-RTT reuse. */
  offerPreconnectedSocket(host: string, port: number, socket: TLSSocket): void {
    this.preconnected.offer(host, port, socket);
  }

  override destroy(): void {
    this.preconnected.destroyAll();
    super.destroy();
  }

  createConnection(
    options: ConnectionOptions & { readonly host?: string; readonly port?: number | string; readonly lookup?: LookupFunction },
    callback?: CreateConnectionCallback,
  ): Duplex | null | undefined {
    if (!callback) {
      // Node's Agent always passes a callback; without one we can't verify after the handshake and before handing off the socket.
      throw new TrueOpenError('SDK_LOCAL', 'NEXUS_TLS_AGENT_MISUSE', 'PinnedHttpsAgent.createConnection requires a callback');
    }
    const host = options.host ?? '';
    const port = options.port !== undefined ? Number(options.port) : 443;
    const warm = this.preconnected.take(host, port);
    if (warm !== undefined) {
      queueMicrotask(() => callback(null, warm));
      return undefined;
    }
    const socket: TLSSocket = tlsConnect({
      ...options,
      lookup: options.lookup ?? this.defaultLookup,
      rejectUnauthorized: false,
      // SNI only accepts a hostname; leave it unset for a direct IP connection, or Node will reject it.
      ...(options.servername === undefined && host !== '' && isIP(host) === 0 ? { servername: host } : {}),
    });
    socket.setNoDelay(true);
    const fail = (err: Error): void => {
      socket.destroy();
      callback(err, socket);
    };
    socket.once('error', fail);
    socket.once('secureConnect', () => {
      socket.removeListener('error', fail);
      let got: string;
      try {
        got = tlsPubkeyHashOfCertificate(socket.getPeerCertificate());
      } catch (err) {
        fail(err as Error);
        return;
      }
      if (got !== this.expectedHash) {
        fail(tlsPubkeyMismatchError(host, got, this.expectedHash));
        return;
      }
      callback(null, socket);
    });
    return undefined;
  }
}

class PooledCaHttpsAgent extends HttpsAgent {
  private readonly preconnected = new PreconnectedSocketQueue();

  constructor(options?: AgentOptions) {
    super({ ...DEFAULT_KEEPALIVE_AGENT_OPTIONS, ...options });
  }

  offerPreconnectedSocket(host: string, port: number, socket: TLSSocket): void {
    this.preconnected.offer(host, port, socket);
  }

  override destroy(): void {
    this.preconnected.destroyAll();
    super.destroy();
  }

  override createConnection(
    options: ConnectionOptions & { readonly host?: string; readonly port?: number | string },
    callback?: CreateConnectionCallback,
  ): Duplex | null | undefined {
    const host = options.host ?? '';
    const port = options.port !== undefined ? Number(options.port) : 443;
    if (callback !== undefined) {
      const warm = this.preconnected.take(host, port);
      if (warm !== undefined) {
        queueMicrotask(() => callback(null, warm));
        return undefined;
      }
    }
    return super.createConnection(options, callback as never);
  }
}

export interface NexusTransportOptions {
  readonly baseUrl: string;
  readonly httpVersion: '1.1';
  readonly nodeOptions?: {
    readonly agent?: PinnedHttpsAgent;
    readonly lookup?: LookupFunction;
  };
}

export interface NexusTransportPolicy {
  /**
   * What to do when an https endpoint has no tls_pubkey_hash on chain:
   * - `reject` (default for discovered Builder endpoints): the nexus endpoint must register a
   *   fingerprint; a missing one is treated as an incomplete descriptor and the connection is
   *   refused.
   * - `certificate-authority`: verify the certificate through the standard CA chain (for manually
   *   configured endpoints or when `allowUnpinnedBuilderTls: true` is opted in). Overridden to
   *   `reject` whenever `NEXUS_TLS_PUBKEY_HASH_REQUIRED=1` or `strictTlsPinning: true` is active.
   */
  readonly unpinnedHttps?: 'reject' | 'certificate-authority';
  /**
   * Allow an `https://` / `grpcs://` Builder endpoint without an on-chain `tls_pubkey_hash` to use
   * standard CA verification when `unpinnedHttps` is not set. Off by default, and still overridden
   * to `'reject'` when `NEXUS_TLS_PUBKEY_HASH_REQUIRED=1` or `strictTlsPinning: true` is active.
   */
  readonly allowUnpinnedBuilderTls?: boolean;
  /**
   * Production strict TLS pinning switch: unconditionally force `'reject'` on any `https://` or
   * `grpcs://` endpoint lacking a valid `tls_pubkey_hash`, overriding `unpinnedHttps` and
   * `allowUnpinnedBuilderTls`. Equivalent to setting `NEXUS_TLS_PUBKEY_HASH_REQUIRED=1`.
   */
  readonly strictTlsPinning?: boolean;
  /**
   * Allow connecting to non-public endpoint addresses (loopback, RFC 1918 private ranges,
   * link-local, CGNAT, unique-local). Off by default: endpoint literals and DNS lookup results
   * must satisfy `isPublicAddress`, and sockets dial the validated IP directly. For local
   * development only, `TRUEOPEN_ALLOW_PRIVATE_ADDRESSES=1` enables this when `allowPrivateAddresses`
   * is omitted. Explicit `allowPrivateAddresses: false`, `strictTlsPinning: true`, or
   * `NEXUS_TLS_PUBKEY_HASH_REQUIRED=1` always enforces public unicast addresses.
   */
  readonly allowPrivateAddresses?: boolean;
  /** Custom DNS resolver used by the endpoint socket lookup (injectable for tests). */
  readonly resolve?: HostResolver;
  /**
   * Allow plaintext `http://` (and `grpc://`) endpoints. Off by default: plaintext gives no
   * confidentiality or integrity, so anyone on the network path can read or rewrite requests
   * and responses. Meant for a localnet only. The env var `TRUEOPEN_ALLOW_INSECURE_HTTP=1` turns
   * it on too. Every endpoint allowed this way logs a warning.
   */
  readonly allowInsecureHttp?: boolean;
  /** Where the insecure-http warning goes; defaults to console.warn. */
  readonly warn?: (message: string) => void;
  /**
   * Share keep-alive connections with every other transport for the same pinned certificate
   * key (default true). A transport is typically built per Builder per call (openTask's
   * ingressTransportFactory, an output source, a prewarm), and without sharing each one opens
   * its own TCP + TLS connection. With sharing, an idle connection that OpenTask, a prewarm
   * or an earlier stream left in the pool is reused. Requests on a shared connection are
   * still signed one by one; a connection only carries one request at a time (HTTP/1.1), and
   * aborting a stream closes only the connection that stream was on. Pass false for a
   * private agent per transport (the old behaviour).
   */
  readonly shareConnections?: boolean;
  /**
   * Opt in to HTTP/2: when `true`, an https endpoint is probed once (TLS ALPN) and, if the peer
   * negotiates `h2`, every RPC and stream to it is multiplexed on one shared HTTP/2 session;
   * a peer that only offers HTTP/1.1 keeps the pooled keep-alive connections. Default `false`:
   * HTTP/1.1 exactly as before this option existed.
   */
  readonly preferHttp2?: boolean;
  /**
   * With `preferHttp2`: how long an endpoint stays on HTTP/1.1 after ALPN did not give `h2` or an
   * HTTP/2 prewarm failed, before the next call probes it again (default
   * DEFAULT_HTTP2_REPROBE_MS). Must be >= 0; the first transport built for an endpoint decides.
   */
  readonly http2ReprobeMs?: number;
}

/** Default lifetime of an HTTP/1.1 fallback on an endpoint that prefers HTTP/2. */
export const DEFAULT_HTTP2_REPROBE_MS = 60_000;

/**
 * Upper bound on the shared pinned agents kept. Past it the oldest is evicted and destroyed,
 * closing its connections; a transport still holding it fails over like on any dropped
 * connection. 64 distinct Builder certificates in one process is far beyond normal use.
 */
const SHARED_AGENT_LIMIT = 64;
const sharedPinnedAgents = new Map<string, PinnedHttpsAgent>();
const sharedPrivatePinnedAgents = new Map<string, PinnedHttpsAgent>();

/**
 * The process-wide keep-alive agent for one pinned certificate key (public-address policy). Every
 * transport built for that key (with shareConnections, the default) uses it, so connections are
 * pooled per Builder rather than per transport.
 */
export function sharedPinnedHttpsAgent(tlsPubkeyHash: string): PinnedHttpsAgent {
  const hash = requireHash(tlsPubkeyHash);
  let agent = sharedPinnedAgents.get(hash);
  if (agent === undefined) {
    agent = new PinnedHttpsAgent(hash, { allowPrivateAddresses: false });
    sharedPinnedAgents.set(hash, agent);
    while (sharedPinnedAgents.size > SHARED_AGENT_LIMIT) {
      const oldest = sharedPinnedAgents.keys().next().value as string;
      sharedPinnedAgents.get(oldest)?.destroy();
      sharedPinnedAgents.delete(oldest);
    }
  }
  return agent;
}

function sharedPrivatePinnedHttpsAgent(tlsPubkeyHash: string): PinnedHttpsAgent {
  const hash = requireHash(tlsPubkeyHash);
  let agent = sharedPrivatePinnedAgents.get(hash);
  if (agent === undefined) {
    agent = new PinnedHttpsAgent(hash, { allowPrivateAddresses: true });
    sharedPrivatePinnedAgents.set(hash, agent);
    while (sharedPrivatePinnedAgents.size > SHARED_AGENT_LIMIT) {
      const oldest = sharedPrivatePinnedAgents.keys().next().value as string;
      sharedPrivatePinnedAgents.get(oldest)?.destroy();
      sharedPrivatePinnedAgents.delete(oldest);
    }
  }
  return agent;
}

/** When the NEXUS_TLS_PUBKEY_HASH_REQUIRED env var is 1/true/yes, any https endpoint without a registered fingerprint is rejected. */
export function tlsPubkeyHashRequiredByEnv(env: NodeJS.ProcessEnv = process.env): boolean {
  return envFlag(env.NEXUS_TLS_PUBKEY_HASH_REQUIRED);
}

/** When the TRUEOPEN_ALLOW_INSECURE_HTTP env var is 1/true/yes, plaintext http:// nexus endpoints are allowed (localnet only). */
export function insecureHttpAllowedByEnv(env: NodeJS.ProcessEnv = process.env): boolean {
  return envFlag(env.TRUEOPEN_ALLOW_INSECURE_HTTP);
}

/**
 * When the TRUEOPEN_ALLOW_PRIVATE_ADDRESSES env var is 1/true/yes, non-public nexus endpoint
 * addresses are opted in for local development unless overridden by explicit `allowPrivateAddresses: false`
 * or strict TLS pinning (`strictTlsPinning: true` / `NEXUS_TLS_PUBKEY_HASH_REQUIRED=1`).
 */
export function privateAddressesAllowedByEnv(env: NodeJS.ProcessEnv = process.env): boolean {
  return envFlag(env.TRUEOPEN_ALLOW_PRIVATE_ADDRESSES);
}

/**
 * Resolves the effective private-address policy:
 * - `strictTlsPinning: true` or `NEXUS_TLS_PUBKEY_HASH_REQUIRED=1` unconditionally forbids non-public addresses.
 * - An explicit boolean `policy.allowPrivateAddresses` (`true` or `false`) takes precedence over environment variables.
 * - Otherwise falls back to `TRUEOPEN_ALLOW_PRIVATE_ADDRESSES=1` (default `false`).
 */
export function resolveAllowPrivateAddresses(
  policy?: { readonly allowPrivateAddresses?: boolean; readonly strictTlsPinning?: boolean },
  env: NodeJS.ProcessEnv = process.env,
): boolean {
  if (policy?.strictTlsPinning === true || tlsPubkeyHashRequiredByEnv(env)) {
    return false;
  }
  if (policy?.allowPrivateAddresses !== undefined) {
    return policy.allowPrivateAddresses === true;
  }
  return privateAddressesAllowedByEnv(env);
}

function envFlag(value: string | undefined): boolean {
  const raw = (value ?? '').trim().toLowerCase();
  return raw === '1' || raw === 'true' || raw === 'yes';
}

/** Endpoints already warned about through the default sink, so the console is told once each. */
const warnedInsecureHttp = new Set<string>();

/**
 * Warns that an endpoint is plaintext.
 *
 * A transport is constructed per endpoint per openTask, so warning unconditionally means one
 * message per endpoint per request -- which is how a warning becomes noise people filter out.
 * The default console sink therefore speaks once per endpoint per process. An injected `warn` is
 * the caller's own sink and always fires, so tests and structured loggers see every occurrence.
 */
function warnInsecureHttp(baseUrl: string, warn: ((message: string) => void) | undefined): void {
  const message =
    `WARNING: nexus endpoint ${baseUrl} uses plaintext http (insecure http explicitly allowed); ` +
    'requests and responses can be read and modified on the network path. Use this on a localnet only.';
  if (warn !== undefined) {
    warn(message);
    return;
  }
  if (warnedInsecureHttp.has(baseUrl)) return;
  warnedInsecureHttp.add(baseUrl);
  console.warn(message);
}

/** The structured error isTLSPubkeyMismatch looks for. */
export function tlsPubkeyMismatchError(host: string, got: string, expected: string): TrueOpenError {
  return new TrueOpenError(
    'NEXUS_INGRESS',
    NEXUS_TLS_PUBKEY_MISMATCH,
    `${NEXUS_TLS_PUBKEY_MISMATCH}: nexus ${host} presented certificate pubkey sha256 ${got}, chain descriptor commits ${expected}`,
  );
}

/** Error code for a handshake verification failure; callers use it to decide whether to re-read the descriptor and retry once. */
export const NEXUS_TLS_PUBKEY_MISMATCH = 'NEXUS_TLS_PUBKEY_MISMATCH';

/**
 * Whether `err` means "the certificate public key doesn't match the on-chain
 * fingerprint". The verification failure happens at the socket connection
 * stage, and gets wrapped layer by layer by Connect / IngressClient
 * (ConnectError.cause, TrueOpenError.cause), so we only walk the cause chain
 * looking for a structured TrueOpenError. We don't inspect the message text:
 * the reason string returned by the server is attacker-controlled and can't
 * be used to drive a "re-read the descriptor and resend" decision.
 */
export function isTLSPubkeyMismatch(err: unknown): boolean {
  let current: unknown = err;
  for (let depth = 0; depth < 8 && current !== undefined && current !== null; depth += 1) {
    if (current instanceof TrueOpenError && current.code === NEXUS_TLS_PUBKEY_MISMATCH) return true;
    current = (current as { cause?: unknown }).cause;
  }
  return false;
}

/**
 * Derive Connect transport options from the on-chain endpoint uri and
 * tls_pubkey_hash.
 *
 * - `grpc://` / `grpcs://` are normalized to http(s).
 * - https with an on-chain hash: use PinnedHttpsAgent to verify the
 *   certificate public key during the handshake.
 * - https without an on-chain hash: standard CA verification by default, or
 *   refused under `unpinnedHttps: 'reject'` / `NEXUS_TLS_PUBKEY_HASH_REQUIRED=1`.
 * - http: refused unless `allowInsecureHttp` or `TRUEOPEN_ALLOW_INSECURE_HTTP=1`
 *   opts in, and then logged as a warning.
 *
 * https is never downgraded to http, whatever the handshake does.
 */
export function nexusTransportOptions(uri: string, tlsPubkeyHash = '', policy: NexusTransportPolicy = {}): NexusTransportOptions {
  const { baseUrl, pin } = resolveNexusEndpoint(uri, tlsPubkeyHash, policy);
  const allowPrivate = resolveAllowPrivateAddresses(policy);
  if (pin !== '') {
    const agent =
      policy.shareConnections === false || policy.resolve !== undefined
        ? new PinnedHttpsAgent(pin, {
            allowPrivateAddresses: allowPrivate,
            ...(policy.resolve !== undefined ? { resolve: policy.resolve } : {}),
          })
        : allowPrivate
          ? sharedPrivatePinnedHttpsAgent(pin)
          : sharedPinnedHttpsAgent(pin);
    return { baseUrl, httpVersion: '1.1', nodeOptions: { agent } };
  }
  if (!allowPrivate || policy.resolve !== undefined) {
    return {
      baseUrl,
      httpVersion: '1.1',
      nodeOptions: { lookup: createEndpointLookup(allowPrivate, policy.resolve) },
    };
  }
  return { baseUrl, httpVersion: '1.1' };
}

/**
 * Applies the endpoint policy of nexusTransportOptions without choosing an HTTP stack: returns
 * the http(s) base URL and the certificate pin to enforce (`''` for CA verification on https, or
 * for an http endpoint that the policy allowed), or throws for a refused endpoint. Shared by the
 * HTTP/1.1 Connect transport and the HTTP/2 gRPC ShieldRelayService transport.
 */
export function resolveNexusEndpoint(
  uri: string,
  tlsPubkeyHash = '',
  policy: Omit<NexusTransportPolicy, 'shareConnections'> = {},
): { readonly baseUrl: string; readonly pin: string } {
  const baseUrl = nexusHttpBaseUri(uri);
  const strictRequired = policy.strictTlsPinning === true || tlsPubkeyHashRequiredByEnv();
  const allowPrivate = resolveAllowPrivateAddresses(policy);
  if (baseUrl.startsWith('https://')) {
    const hash = tlsPubkeyHash.trim() === '' ? '' : requireHash(tlsPubkeyHash);
    if (hash === '') {
      if (
        policy.unpinnedHttps !== undefined &&
        policy.unpinnedHttps !== 'reject' &&
        policy.unpinnedHttps !== 'certificate-authority'
      ) {
        throw new TrueOpenError('SDK_LOCAL', 'NEXUS_TLS_POLICY_INVALID', `unknown unpinnedHttps policy ${JSON.stringify(policy.unpinnedHttps)}`);
      }
      const effectiveUnpinned: 'reject' | 'certificate-authority' = strictRequired
        ? 'reject'
        : policy.unpinnedHttps ?? (policy.allowUnpinnedBuilderTls === true ? 'certificate-authority' : 'reject');
      if (effectiveUnpinned === 'reject') {
        throw new TrueOpenError(
          'CHAIN_REJECT',
          'NEXUS_TLS_PUBKEY_HASH_REQUIRED',
          `nexus endpoint ${baseUrl} is https but its descriptor carries no tls_pubkey_hash; the Builder must register its certificate fingerprint`,
        );
      }
    }
    assertEndpointHostAllowed(baseUrl, allowPrivate);
    return { baseUrl, pin: hash };
  }
  if (baseUrl.startsWith('http://')) {
    if (strictRequired || (policy.allowInsecureHttp !== true && !insecureHttpAllowedByEnv())) {
      throw new TrueOpenError(
        'SDK_LOCAL',
        'NEXUS_INSECURE_HTTP_REFUSED',
        `nexus endpoint ${baseUrl} is plaintext http; refusing to connect. ` +
          'For a localnet only, opt in with allowInsecureHttp: true or TRUEOPEN_ALLOW_INSECURE_HTTP=1',
      );
    }
    if (tlsPubkeyHash.trim() !== '') requireHash(tlsPubkeyHash);
    assertEndpointHostAllowed(baseUrl, allowPrivate);
    warnInsecureHttp(baseUrl, policy.warn);
    return { baseUrl, pin: '' };
  }
  throw new TrueOpenError('SDK_LOCAL', 'NEXUS_ENDPOINT_SCHEME_UNSUPPORTED', `nexus endpoint ${JSON.stringify(uri)} is not an http(s) or grpc(s) uri`);
}

interface SharedTransportEntry {
  readonly transport: Transport;
  readonly baseUrl: string;
  readonly pin: string;
  readonly preferHttp2: boolean;
  readonly h1Agent: HttpAgent;
  readonly https: boolean;
  readonly lookup: LookupFunction | undefined;
  protocol: 'unknown' | 'h2' | 'h1';
  /** When `protocol` is an 'h1' fallback of an HTTP/2-preferring https endpoint: probe again from this time on. */
  reprobeAt: number;
  readonly reprobeMs: number;
  probeInFlight?: Promise<'h2' | 'h1'> | undefined;
  h2SessionManager?: Http2SessionManager | undefined;
  h2Transport?: Transport | undefined;
  readonly h1Transport: Transport;
  destroy(): void;
}

const defaultPublicLookup = createEndpointLookup(false);
const sharedTransports = new Map<string, SharedTransportEntry>();
const sharedCaHttpsAgent = new PooledCaHttpsAgent({ lookup: defaultPublicLookup });
const sharedPrivateCaHttpsAgent = new PooledCaHttpsAgent();
const sharedPlainHttpAgent = new HttpAgentClass({
  keepAlive: true,
  keepAliveMsecs: 30_000,
  maxFreeSockets: 64,
  scheduling: 'lifo',
  lookup: defaultPublicLookup,
});
const sharedPrivatePlainHttpAgent = new HttpAgentClass({
  keepAlive: true,
  keepAliveMsecs: 30_000,
  maxFreeSockets: 64,
  scheduling: 'lifo',
});

/**
 * TLS socket offering only `h2` whose `'secureConnect'` event is gated until SPKI sha256 matches
 * `pin`, preventing `node:http2` from sending its connection preface to an unverified peer.
 */
function pinnedH2Socket(authority: URL, pin: string, lookup?: LookupFunction): TLSSocket {
  const host = authority.hostname.replace(/^\[(.*)\]$/, '$1');
  const port = authority.port === '' ? 443 : Number(authority.port);
  const socket = tlsConnect({
    host,
    port,
    ...(lookup !== undefined ? { lookup } : {}),
    ALPNProtocols: ['h2'],
    rejectUnauthorized: false,
    ...(isIP(host) === 0 ? { servername: host } : {}),
  });
  socket.setNoDelay(true);
  const emit = socket.emit as (this: TLSSocket, event: string | symbol, ...args: unknown[]) => boolean;
  socket.emit = function pinnedEmit(this: TLSSocket, event: string | symbol, ...args: unknown[]): boolean {
    if (event === 'secureConnect') {
      let got: string;
      try {
        got = tlsPubkeyHashOfCertificate(socket.getPeerCertificate());
      } catch (err) {
        socket.destroy(err as Error);
        return false;
      }
      if (got !== pin) {
        socket.destroy(tlsPubkeyMismatchError(host, got, pin));
        return false;
      }
    }
    return emit.call(this, event, ...args);
  } as TLSSocket['emit'];
  return socket;
}

function probeHttpsEndpointAlpn(
  baseUrl: string,
  pin: string,
  h1Agent: PinnedHttpsAgent | PooledCaHttpsAgent | undefined,
  timeoutMs = 5_000,
  lookup?: LookupFunction,
): Promise<'h2' | 'h1'> {
  const parsed = new URL(baseUrl);
  const host = parsed.hostname.replace(/^\[(.*)\]$/, '$1');
  const port = parsed.port === '' ? 443 : Number(parsed.port);
  return new Promise<'h2' | 'h1'>((resolve, reject) => {
    let settled = false;
    const socket = tlsConnect({
      host,
      port,
      ...(lookup !== undefined ? { lookup } : {}),
      ALPNProtocols: ['h2', 'http/1.1'],
      rejectUnauthorized: pin === '',
      ...(isIP(host) === 0 ? { servername: host } : {}),
    });
    socket.setNoDelay(true);
    const fail = (err: Error): void => {
      if (settled) return;
      settled = true;
      socket.destroy();
      reject(err);
    };
    socket.setTimeout(timeoutMs, () => fail(new Error(`nexus TLS handshake timed out after ${timeoutMs}ms`)));
    socket.once('error', fail);
    socket.once('secureConnect', () => {
      if (settled) return;
      socket.setTimeout(0);
      socket.removeListener('error', fail);
      if (pin !== '') {
        let got: string;
        try {
          got = tlsPubkeyHashOfCertificate(socket.getPeerCertificate());
        } catch (err) {
          fail(err as Error);
          return;
        }
        if (got !== pin) {
          fail(tlsPubkeyMismatchError(host, got, pin));
          return;
        }
      }
      settled = true;
      if (socket.alpnProtocol === 'h2') {
        socket.destroy();
        resolve('h2');
        return;
      }
      if (h1Agent !== undefined) {
        h1Agent.offerPreconnectedSocket(host, port, socket);
      } else {
        socket.destroy();
      }
      resolve('h1');
    });
  });
}

function isNodeSocketError(err: unknown): boolean {
  if (err === null || typeof err !== 'object') return false;
  const c = err as { syscall?: unknown; code?: unknown };
  return typeof c.syscall === 'string' || (typeof c.code === 'string' && /^E[A-Z]+$/.test(c.code));
}

function wrapProbeConnectError(err: unknown): ConnectError {
  if (err instanceof ConnectError) return err;
  const message = (err as { message?: string })?.message ?? String(err);
  const code = isNodeSocketError(err) ? Code.Unavailable : Code.Unknown;
  return new ConnectError(message, code, undefined, undefined, err);
}

/**
 * Puts an HTTP/2-preferring endpoint on HTTP/1.1 until `reprobeAt`: new RPCs and streams go to the
 * HTTP/1.1 pool. An existing HTTP/2 session is only detached, never aborted here: streams already
 * running on it (other callers' output subscriptions on this Builder) finish undisturbed, and the
 * session then closes itself on its idle timeout (idleConnectionTimeoutMs, 120 s). Aborting it would cut every
 * in-flight stream to that Builder because one health probe failed.
 */
function fallBackToH1(entry: SharedTransportEntry): void {
  entry.h2SessionManager = undefined;
  entry.h2Transport = undefined;
  entry.protocol = 'h1';
  entry.reprobeAt = Date.now() + entry.reprobeMs;
}

/** An expired HTTP/1.1 fallback goes back to 'unknown', so the next call probes ALPN again. */
function expireH1Fallback(entry: SharedTransportEntry): void {
  if (entry.protocol === 'h1' && entry.https && entry.preferHttp2 && Date.now() >= entry.reprobeAt) {
    entry.protocol = 'unknown';
  }
}

function buildAdaptiveTransportEntry(
  baseUrl: string,
  pin: string,
  opts: {
    readonly shareConnections: boolean;
    readonly preferHttp2: boolean;
    readonly reprobeMs?: number;
    readonly allowPrivateAddresses?: boolean;
    readonly resolve?: HostResolver;
  },
): SharedTransportEntry {
  const https = baseUrl.startsWith('https://');
  const allowPrivate = opts.allowPrivateAddresses === true;
  const lookup: LookupFunction | undefined =
    allowPrivate && opts.resolve === undefined ? undefined : createEndpointLookup(allowPrivate, opts.resolve);
  const canUseSharedAgent = opts.shareConnections && opts.resolve === undefined;
  const h1HttpsAgent: PinnedHttpsAgent | PooledCaHttpsAgent | undefined = https
    ? pin !== ''
      ? canUseSharedAgent
        ? allowPrivate
          ? sharedPrivatePinnedHttpsAgent(pin)
          : sharedPinnedHttpsAgent(pin)
        : new PinnedHttpsAgent(pin, {
            allowPrivateAddresses: allowPrivate,
            ...(opts.resolve !== undefined ? { resolve: opts.resolve } : {}),
          })
      : canUseSharedAgent
        ? allowPrivate
          ? sharedPrivateCaHttpsAgent
          : sharedCaHttpsAgent
        : new PooledCaHttpsAgent(lookup !== undefined ? { lookup } : undefined)
    : undefined;
  const h1Agent: HttpAgent = https
    ? h1HttpsAgent!
    : canUseSharedAgent
      ? allowPrivate
        ? sharedPrivatePlainHttpAgent
        : sharedPlainHttpAgent
      : new HttpAgentClass({
          keepAlive: true,
          keepAliveMsecs: 30_000,
          maxFreeSockets: 64,
          scheduling: 'lifo',
          ...(lookup !== undefined ? { lookup } : {}),
        });

  const h1Transport = createConnectTransport({
    baseUrl,
    httpVersion: '1.1',
    nodeOptions: { agent: h1Agent, ...(lookup !== undefined ? { lookup } : {}) },
  });

  const ensureH2Transport = (entry: SharedTransportEntry): { sessionManager: Http2SessionManager; transport: Transport } => {
    if (entry.h2SessionManager !== undefined && entry.h2Transport !== undefined) {
      return { sessionManager: entry.h2SessionManager, transport: entry.h2Transport };
    }
    const h2NodeOptions: SecureClientSessionOptions | undefined =
      pin !== ''
        ? { createConnection: (authority: URL) => pinnedH2Socket(authority, pin, lookup) }
        : lookup !== undefined
          ? { lookup }
          : undefined;
    const sessionManager = new Http2SessionManager(
      baseUrl,
      { idleConnectionTimeoutMs: 120_000, pingIntervalMs: 30_000 },
      h2NodeOptions,
    );
    const transport = createConnectTransport({
      baseUrl,
      httpVersion: '2',
      sessionManager,
    });
    entry.h2SessionManager = sessionManager;
    entry.h2Transport = transport;
    return { sessionManager, transport };
  };

  const resolveProtocol = async (entry: SharedTransportEntry): Promise<Transport> => {
    expireH1Fallback(entry);
    if (entry.protocol === 'h1') return entry.h1Transport;
    if (entry.protocol === 'h2') return ensureH2Transport(entry).transport;
    if (entry.probeInFlight === undefined) {
      const p = probeHttpsEndpointAlpn(baseUrl, pin, h1HttpsAgent, 5_000, lookup).finally(() => {
        if (entry.probeInFlight === p) entry.probeInFlight = undefined;
      });
      entry.probeInFlight = p;
    }
    let negotiated: 'h2' | 'h1';
    try {
      negotiated = await entry.probeInFlight;
    } catch (err) {
      throw wrapProbeConnectError(err);
    }
    if (negotiated === 'h2') {
      entry.protocol = 'h2';
      return ensureH2Transport(entry).transport;
    }
    fallBackToH1(entry);
    return entry.h1Transport;
  };

  const entry: SharedTransportEntry = {
    baseUrl,
    pin,
    preferHttp2: opts.preferHttp2,
    h1Agent,
    https,
    lookup,
    protocol: https && opts.preferHttp2 ? 'unknown' : 'h1',
    reprobeAt: 0,
    reprobeMs: Math.max(0, opts.reprobeMs ?? DEFAULT_HTTP2_REPROBE_MS),
    h1Transport,
    transport: {
      async unary(method, signal, timeoutMs, header, message, contextValues) {
        const chosen = await resolveProtocol(entry);
        return chosen.unary(method, signal, timeoutMs, header, message, contextValues);
      },
      async stream(method, signal, timeoutMs, header, input, contextValues) {
        const chosen = await resolveProtocol(entry);
        return chosen.stream(method, signal, timeoutMs, header, input, contextValues);
      },
    },
    destroy() {
      entry.h2SessionManager?.abort();
      if (!canUseSharedAgent) {
        h1Agent.destroy();
      }
    },
  };
  return entry;
}

function getOrCreateSharedTransportEntry(
  baseUrl: string,
  pin: string,
  preferHttp2: boolean,
  reprobeMs?: number,
  allowPrivateAddresses = false,
): SharedTransportEntry {
  const key = `${baseUrl}|${pin}|${preferHttp2 ? 'h2' : 'h1'}|${allowPrivateAddresses ? 'priv' : 'pub'}`;
  let existing = sharedTransports.get(key);
  if (existing !== undefined) {
    // Refresh LRU order.
    sharedTransports.delete(key);
    sharedTransports.set(key, existing);
    return existing;
  }
  existing = buildAdaptiveTransportEntry(baseUrl, pin, {
    shareConnections: true,
    preferHttp2,
    allowPrivateAddresses,
    ...(reprobeMs !== undefined ? { reprobeMs } : {}),
  });
  sharedTransports.set(key, existing);
  while (sharedTransports.size > SHARED_AGENT_LIMIT) {
    const oldestKey = sharedTransports.keys().next().value as string;
    sharedTransports.get(oldestKey)?.destroy();
    sharedTransports.delete(oldestKey);
  }
  return existing;
}

/**
 * Connect transport for the nexus IngressAPI; usable directly as TrueOpenClient.ingressTransportFactory.
 *
 * Default: HTTP/1.1 over the keep-alive agent of nexusTransportOptions. With
 * `policy.preferHttp2: true`, transports for the same `(baseUrl, tlsPubkeyHash)` share one
 * adaptive instance: an https peer that negotiates `h2` (ALPN) multiplexes concurrent RPCs and
 * streams on one HTTP/2 session; any other peer uses the shared HTTP/1.1 keep-alive pool, and is
 * probed again after `http2ReprobeMs`.
 */
export function nexusIngressTransport(uri: string, tlsPubkeyHash = '', policy: NexusTransportPolicy = {}): Transport {
  if (policy.preferHttp2 !== true) {
    return createConnectTransport(nexusTransportOptions(uri, tlsPubkeyHash, policy));
  }
  const { baseUrl, pin } = resolveNexusEndpoint(uri, tlsPubkeyHash, policy);
  const reprobe = policy.http2ReprobeMs !== undefined ? { reprobeMs: policy.http2ReprobeMs } : {};
  const allowPrivate = resolveAllowPrivateAddresses(policy);
  if (policy.shareConnections === false || policy.resolve !== undefined) {
    return buildAdaptiveTransportEntry(baseUrl, pin, {
      shareConnections: false,
      preferHttp2: true,
      allowPrivateAddresses: allowPrivate,
      ...(policy.resolve !== undefined ? { resolve: policy.resolve } : {}),
      ...reprobe,
    }).transport;
  }
  return getOrCreateSharedTransportEntry(baseUrl, pin, true, policy.http2ReprobeMs, allowPrivate).transport;
}

/** Options for prewarmNexusConnections. */
export interface PrewarmNexusOptions extends NexusTransportPolicy {
  /**
   * How many idle connections to leave in the pool (default DEFAULT_PREWARM_CONNECTIONS, at
   * most MAX_PREWARM_CONNECTIONS). An order uses up to three at once on one Builder: OpenTask,
   * then the task event stream and SubscribeOutput side by side (HTTP/1.1 runs one request
   * per connection), so two leaves one spare after OpenTask returns its own. When the peer
   * negotiates HTTP/2 (`h2` ALPN), one multiplexed HTTP/2 session serves all concurrent streams.
   */
  readonly connections?: number;
  /** Per-connection time limit in milliseconds (default 5000). */
  readonly timeoutMs?: number;
}

/** Default idle connections a prewarm leaves per Builder. */
export const DEFAULT_PREWARM_CONNECTIONS = 2;
/** Upper bound on prewarmed connections per call. */
export const MAX_PREWARM_CONNECTIONS = 8;

async function warmHttp2Healthz(sessionManager: Http2SessionManager, timeoutMs: number): Promise<boolean> {
  const state = await sessionManager.connect();
  if (state === 'error') return false;
  let req;
  try {
    req = await sessionManager.request('GET', '/healthz', {}, {});
  } catch {
    return false;
  }
  return new Promise<boolean>((resolve) => {
    let settled = false;
    const finish = (ok: boolean): void => {
      if (settled) return;
      settled = true;
      resolve(ok);
    };
    req.setTimeout(timeoutMs, () => {
      req.close();
      finish(false);
    });
    req.on('response', () => {
      req.on('data', () => sessionManager.notifyResponseByteRead(req));
      req.on('end', () => finish(true));
      req.on('error', () => finish(false));
      req.on('close', () => finish(false));
    });
    req.on('error', () => finish(false));
    req.on('close', () => finish(false));
    req.end();
  });
}

/**
 * Opens connections to a nexus ahead of use, so that a later OpenTask or stream on the same
 * endpoint skips the TCP + TLS handshake.
 *
 * When `shareConnections !== false` and the HTTPS peer negotiates `h2` ALPN, prewarms the shared
 * multiplexed HTTP/2 session in `nexusIngressTransport`'s pool; otherwise sends `connections`
 * concurrent `GET /healthz` requests through the shared keep-alive HTTP/1.1 agent and leaves the
 * warm connections in its idle pool. The same TLS rules apply as for the transport: a pinned
 * certificate is checked before any byte is sent, and https is never downgraded.
 *
 * Best effort: resolves with how many connections completed and never rejects for a network
 * failure (the real request will fail and report it). It does reject when the endpoint itself
 * is refused by policy (plaintext http without opt-in, a malformed fingerprint).
 */
export async function prewarmNexusConnections(uri: string, tlsPubkeyHash = '', opts: PrewarmNexusOptions = {}): Promise<number> {
  const options = nexusTransportOptions(uri, tlsPubkeyHash, opts);
  const n = Math.min(MAX_PREWARM_CONNECTIONS, Math.max(1, Math.floor(opts.connections ?? DEFAULT_PREWARM_CONNECTIONS)));
  const timeoutMs = opts.timeoutMs ?? 5000;
  const shareConnections = opts.shareConnections !== false;
  const preferHttp2 = opts.preferHttp2 === true;

  const url = new URL('/healthz', options.baseUrl);
  const https = url.protocol === 'https:';
  const allowPrivate = resolveAllowPrivateAddresses(opts);
  // The entry nexusIngressTransport uses for this endpoint under the same policy (same key).
  const sharedEntry =
    shareConnections && preferHttp2 && opts.resolve === undefined
      ? getOrCreateSharedTransportEntry(
          options.baseUrl,
          resolveNexusEndpoint(uri, tlsPubkeyHash, opts).pin,
          true,
          opts.http2ReprobeMs,
          allowPrivate,
        )
      : undefined;

  if (https && sharedEntry !== undefined) {
    const entry = sharedEntry;
    expireH1Fallback(entry);
    if (entry.protocol === 'unknown') {
      try {
        const h1HttpsAgent = entry.h1Agent as PinnedHttpsAgent | PooledCaHttpsAgent;
        const negotiated = await probeHttpsEndpointAlpn(options.baseUrl, entry.pin, h1HttpsAgent, timeoutMs, entry.lookup);
        if (negotiated === 'h2') entry.protocol = 'h2';
        else fallBackToH1(entry);
      } catch {
        return 0;
      }
    }
    // A session that already exists is in use (or will reconnect and ping by itself): it is warm,
    // and a probe request on it would queue behind the live streams when it is at the peer's
    // concurrent-stream limit and time out for a reason that says nothing about its health.
    if (entry.protocol === 'h2' && entry.h2SessionManager !== undefined) return n;
    if (entry.protocol === 'h2') {
      try {
        if (entry.h2SessionManager === undefined) {
          const h2NodeOptions: SecureClientSessionOptions | undefined =
            entry.pin !== ''
              ? { createConnection: (authority: URL) => pinnedH2Socket(authority, entry.pin, entry.lookup) }
              : entry.lookup !== undefined
                ? { lookup: entry.lookup }
                : undefined;
          const sm = new Http2SessionManager(
            options.baseUrl,
            { idleConnectionTimeoutMs: 120_000, pingIntervalMs: 30_000 },
            h2NodeOptions,
          );
          entry.h2SessionManager = sm;
          entry.h2Transport = createConnectTransport({ baseUrl: options.baseUrl, httpVersion: '2', sessionManager: sm });
        }
        const ok = await warmHttp2Healthz(entry.h2SessionManager, timeoutMs);
        if (ok) return n;
        // The HTTP/2 warm-up failed (a timeout, a peer that rejects the framing): use the
        // HTTP/1.1 pool for now, and probe again once the fallback expires.
        fallBackToH1(entry);
      } catch {
        fallBackToH1(entry);
      }
    }
  }

  const agent: HttpAgent =
    options.nodeOptions?.agent ??
    sharedEntry?.h1Agent ??
    (https ? httpsGlobalAgent : httpGlobalAgent);
  const prewarmLookup: LookupFunction | undefined =
    options.nodeOptions?.lookup ??
    sharedEntry?.lookup ??
    (allowPrivate && opts.resolve === undefined ? undefined : createEndpointLookup(allowPrivate, opts.resolve));
  const once = (): Promise<boolean> =>
    new Promise<boolean>((resolve) => {
      let ended = false;
      const onResponse = (res: IncomingMessage): void => {
        res.on('end', () => {
          ended = true;
          resolve(true);
        });
        res.on('error', () => resolve(false));
        res.on('close', () => resolve(ended));
        res.resume();
      };
      const req = (https ? httpsRequest : httpRequest)(
        url,
        { method: 'GET', agent, ...(prewarmLookup !== undefined ? { lookup: prewarmLookup } : {}) },
        onResponse,
      );
      req.setTimeout(timeoutMs, () => req.destroy());
      req.on('error', () => resolve(false));
      req.on('close', () => resolve(ended));
      req.end();
    });
  const done = await Promise.all(Array.from({ length: n }, once));
  return done.filter(Boolean).length;
}
