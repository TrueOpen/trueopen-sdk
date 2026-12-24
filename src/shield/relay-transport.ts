/**
 * Native gRPC (HTTP/2) transport for nexus.v1.ShieldRelayService, with the same endpoint policy
 * as the IngressAPI transport in transport/nexus-tls.ts.
 *
 * ShieldRelayService is native gRPC only (shield_relay.proto): the Connect
 * protocol over HTTP/1.1 that nexusIngressTransport speaks is not served for it. This builds
 * `createGrpcTransport` over HTTP/2 instead and keeps the TLS rules:
 * - https with the on-chain tls_pubkey_hash: CA validation is off (the nexus certificate is
 *   self-signed) and the certificate's SPKI sha256 is compared right after the handshake, before
 *   the HTTP/2 session writes its preface; a mismatch destroys the socket and the call fails
 *   with NEXUS_TLS_PUBKEY_MISMATCH in its cause chain (isTLSPubkeyMismatch).
 * - https without a hash: CA verification, or refused under `unpinnedHttps: 'reject'` /
 *   NEXUS_TLS_PUBKEY_HASH_REQUIRED=1.
 * - http (h2c): refused unless `allowInsecureHttp` / TRUEOPEN_ALLOW_INSECURE_HTTP=1, then warned.
 *
 * Only available under the Node runtime (node:http2 / node:tls); exported from
 * `trueopen-sdk/node`.
 */
import { connect as tlsConnect } from 'node:tls';
import type { TLSSocket } from 'node:tls';
import { isIP } from 'node:net';
import type { LookupFunction } from 'node:net';
import type { SecureClientSessionOptions } from 'node:http2';
import { createGrpcTransport } from '@connectrpc/connect-node';
import type { GrpcTransportOptions } from '@connectrpc/connect-node';
import type { Transport } from '@connectrpc/connect';
import {
  createEndpointLookup,
  resolveAllowPrivateAddresses,
  resolveNexusEndpoint,
  tlsPubkeyHashOfCertificate,
  tlsPubkeyMismatchError,
} from '../transport/nexus-tls';
import type { NexusTransportPolicy } from '../transport/nexus-tls';

/** Endpoint policy for shieldRelayTransport; the same switches as the IngressAPI transport. */
export type ShieldRelayTransportPolicy = Omit<NexusTransportPolicy, 'shareConnections'>;

/**
 * gRPC transport options for a Builder's ShieldRelayService endpoint (`grpcs://`, `https://`,
 * or with opt-in `grpc://` / `http://`) and its on-chain tls_pubkey_hash.
 */
export function shieldRelayTransportOptions(
  uri: string,
  tlsPubkeyHash = '',
  policy: ShieldRelayTransportPolicy = {},
): GrpcTransportOptions {
  const { baseUrl, pin } = resolveNexusEndpoint(uri, tlsPubkeyHash, policy);
  const allowPrivate = resolveAllowPrivateAddresses(policy);
  const lookup: LookupFunction | undefined =
    allowPrivate && policy.resolve === undefined ? undefined : createEndpointLookup(allowPrivate, policy.resolve);
  if (pin === '') {
    return lookup !== undefined ? { baseUrl, nodeOptions: { lookup } } : { baseUrl };
  }
  const nodeOptions: SecureClientSessionOptions = {
    createConnection: (authority: URL) => pinnedH2Socket(authority, pin, lookup),
  };
  return { baseUrl, nodeOptions };
}

/** gRPC transport for ShieldRelayClient; see shieldRelayTransportOptions. */
export function shieldRelayTransport(uri: string, tlsPubkeyHash = '', policy: ShieldRelayTransportPolicy = {}): Transport {
  return createGrpcTransport(shieldRelayTransportOptions(uri, tlsPubkeyHash, policy));
}

/**
 * A TLS socket offering only h2 whose 'secureConnect' is held back until the certificate matches
 * the pin. node:http2 waits for that event before it sets the session up and writes its
 * connection preface, so a mismatching peer never receives a byte of HTTP/2: the socket is
 * destroyed with NEXUS_TLS_PUBKEY_MISMATCH instead, which fails the pending call. (Destroying it
 * from an ordinary listener is not enough: http2's own listener still runs on the dead socket.)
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
    // SNI only accepts a hostname; leave it unset for a direct IP connection.
    ...(isIP(host) === 0 ? { servername: host } : {}),
  });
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
