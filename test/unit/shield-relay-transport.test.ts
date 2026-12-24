import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { createSecureServer, createServer } from 'node:http2';
import type { Http2SecureServer, Http2Server, Http2Session, IncomingHttpHeaders } from 'node:http2';
import type { AddressInfo } from 'node:net';
import { create } from '@bufbuild/protobuf';
import { connectNodeAdapter } from '@connectrpc/connect-node';
import type { ConnectRouter } from '@connectrpc/connect';
import { shieldRelayTransport, shieldRelayTransportOptions } from '../../src/node';
import { ShieldRelayClient } from '../../src/shield/index';
import { GetShieldRelayPolicyResponseSchema, ShieldRelayService } from '../../src/gen/nexus/v1/shield_relay_pb';
import { AmountSchema } from '../../src/gen/shared/v1/amount_pb';
import { isTLSPubkeyMismatch } from '../../src/transport/nexus-tls';

// Disposable self-signed test certificate shared with nexus-tls.test.ts.
const CERT = readFileSync(new URL('../helpers/tls/cert.pem', import.meta.url));
const KEY = readFileSync(new URL('../helpers/tls/key.pem', import.meta.url));
const PIN = `0x${readFileSync(new URL('../helpers/tls/pubkey_sha256.txt', import.meta.url), 'utf8').trim()}`;
const OTHER_PIN = `0x${'ab'.repeat(32)}`;
const RELAYER = 'trueopen142424242424242424242424242424242ln2dvw';

const seen: { headers: IncomingHttpHeaders; tls: boolean }[] = [];

function routes(router: ConnectRouter): void {
  router.service(ShieldRelayService, {
    getShieldRelayPolicy() {
      return create(GetShieldRelayPolicyResponseSchema, {
        relayEnabled: true,
        relayerAddress: RELAYER,
        minRelayFee: create(AmountSchema, { atomicUnits: '0' }),
        maxRelayFee: create(AmountSchema, { atomicUnits: '100000' }),
        supportedCircuitVersions: [1],
      });
    },
  });
}

function recordingHandler(tls: boolean) {
  // gRPC only: the Connect and gRPC-Web protocols are off, as on a native-gRPC nexus.
  const adapter = connectNodeAdapter({ routes, grpc: true, connect: false, grpcWeb: false });
  return (req: Parameters<typeof adapter>[0], res: Parameters<typeof adapter>[1]) => {
    seen.push({ headers: req.headers, tls });
    adapter(req, res);
  };
}

let tlsServer: Http2SecureServer;
let tlsPort: number;
let h2cServer: Http2Server;
let h2cPort: number;
// The client transports keep their HTTP/2 sessions alive, and server.close() waits for every
// session to end; the servers' sessions are destroyed before closing so afterAll cannot hang.
const sessions = new Set<Http2Session>();
const track = (session: Http2Session): void => {
  sessions.add(session);
  session.on('close', () => sessions.delete(session));
};

beforeAll(async () => {
  tlsServer = createSecureServer({ cert: CERT, key: KEY }, recordingHandler(true));
  tlsServer.on('session', track);
  await new Promise<void>((resolve) => tlsServer.listen(0, '127.0.0.1', resolve));
  tlsPort = (tlsServer.address() as AddressInfo).port;
  h2cServer = createServer(recordingHandler(false));
  h2cServer.on('session', track);
  await new Promise<void>((resolve) => h2cServer.listen(0, '127.0.0.1', resolve));
  h2cPort = (h2cServer.address() as AddressInfo).port;
});

afterAll(async () => {
  const closed = Promise.all([
    new Promise<void>((resolve) => tlsServer.close(() => resolve())),
    new Promise<void>((resolve) => h2cServer.close(() => resolve())),
  ]);
  for (const session of sessions) session.destroy();
  await closed;
});

describe('shieldRelayTransport: native gRPC over HTTP/2 with the on-chain TLS pin', () => {
  const localPolicy = { allowPrivateAddresses: true } as const;

  it('pin matches: the relay answers over gRPC, and no wallet or auth header is sent', async () => {
    const before = seen.length;
    const client = new ShieldRelayClient(shieldRelayTransport(`grpcs://127.0.0.1:${tlsPort}`, PIN, localPolicy));
    const policy = await client.getPolicy();
    expect(policy.relayerAddress).toBe(RELAYER);
    expect(seen.length).toBe(before + 1);
    const { headers, tls } = seen[seen.length - 1]!;
    expect(tls).toBe(true);
    expect(headers['content-type']).toBe('application/grpc+proto');
    expect(headers.authorization).toBeUndefined();
    // Only HTTP/2 pseudo-headers and gRPC protocol headers: nothing that could carry a wallet
    // identity or credential.
    const allowed = (h: string) => h.startsWith(':') || h.startsWith('grpc-') || ['content-type', 'te', 'user-agent'].includes(h);
    expect(Object.keys(headers).filter((h) => !allowed(h))).toEqual([]);
  });

  it('pin mismatch: the call fails with NEXUS_TLS_PUBKEY_MISMATCH and the server sees no request', async () => {
    const before = seen.length;
    const client = new ShieldRelayClient(shieldRelayTransport(`grpcs://127.0.0.1:${tlsPort}`, OTHER_PIN, localPolicy));
    const err = await client.getPolicy().then(
      () => undefined,
      (e: unknown) => e,
    );
    expect(err).toBeDefined();
    expect(isTLSPubkeyMismatch(err)).toBe(true);
    expect(seen.length).toBe(before);
  });

  it('https without a pin is rejected by default and uses CA verification when allowUnpinnedBuilderTls is enabled', async () => {
    const before = seen.length;
    expect(() => shieldRelayTransportOptions(`https://127.0.0.1:${tlsPort}`, '', localPolicy))
      .toThrow(expect.objectContaining({ code: 'NEXUS_TLS_PUBKEY_HASH_REQUIRED' }));
    const client = new ShieldRelayClient(
      shieldRelayTransport(`https://127.0.0.1:${tlsPort}`, '', {
        ...localPolicy,
        allowUnpinnedBuilderTls: true,
      }),
    );
    await expect(client.getPolicy()).rejects.toThrow();
    expect(seen.length).toBe(before);
    expect(() => shieldRelayTransportOptions(`https://127.0.0.1:${tlsPort}`, '', { ...localPolicy, unpinnedHttps: 'reject' }))
      .toThrow(expect.objectContaining({ code: 'NEXUS_TLS_PUBKEY_HASH_REQUIRED' }));
  });

  it('plaintext grpc:// / http:// is refused by default; allowInsecureHttp opts a localnet in (h2c), with a warning', async () => {
    const prev = process.env.TRUEOPEN_ALLOW_INSECURE_HTTP;
    delete process.env.TRUEOPEN_ALLOW_INSECURE_HTTP;
    try {
      for (const uri of [`grpc://127.0.0.1:${h2cPort}`, `http://127.0.0.1:${h2cPort}`]) {
        expect(() => shieldRelayTransport(uri)).toThrow(expect.objectContaining({ code: 'NEXUS_INSECURE_HTTP_REFUSED' }));
      }
      const warnings: string[] = [];
      const client = new ShieldRelayClient(
        shieldRelayTransport(`grpc://127.0.0.1:${h2cPort}`, '', {
          ...localPolicy,
          allowInsecureHttp: true,
          warn: (m) => warnings.push(m),
        }),
      );
      expect(warnings).toHaveLength(1);
      expect((await client.getPolicy()).relayEnabled).toBe(true);
      expect(seen[seen.length - 1]!.tls).toBe(false);
    } finally {
      if (prev !== undefined) process.env.TRUEOPEN_ALLOW_INSECURE_HTTP = prev;
    }
  });

  it('refuses a malformed pin and an unknown scheme', () => {
    expect(() => shieldRelayTransport(`grpcs://127.0.0.1:${tlsPort}`, 'ab'.repeat(32)))
      .toThrow(expect.objectContaining({ code: 'NEXUS_TLS_PUBKEY_HASH_MALFORMED' }));
    expect(() => shieldRelayTransport('ftp://example.invalid')).toThrow(expect.objectContaining({ code: 'NEXUS_ENDPOINT_SCHEME_UNSUPPORTED' }));
  });
});
