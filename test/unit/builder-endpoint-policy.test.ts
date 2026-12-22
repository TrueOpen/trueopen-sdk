import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { createServer as createHttpsServer } from 'node:https';
import type { Server as HttpsServer } from 'node:https';
import type { AddressInfo } from 'node:net';
import { resolveBuilderEndpoints } from '../../src/hub/builder-discovery';
import {
  isEndpointAddressForbidden,
  nexusIngressTransport,
  nexusTransportOptions,
} from '../../src/transport/nexus-tls';
import { IngressClient } from '../../src/transport/ingress-client';
import type { HubReader } from '../../src/transport/hub-reader';
import type { BuilderSetSnapshot, ServiceDescriptorRef } from '../../src/types/hub';

const CERT = readFileSync(new URL('../helpers/tls/cert.pem', import.meta.url));
const KEY = readFileSync(new URL('../helpers/tls/key.pem', import.meta.url));
const EXPECTED_HASH = `0x${readFileSync(new URL('../helpers/tls/pubkey_sha256.txt', import.meta.url), 'utf8').trim()}`;

function makeDescriptor(participantId: string, uri: string, tlsPubkeyHash?: string): ServiceDescriptorRef {
  return {
    participantType: 'PARTICIPANT_TYPE_BUILDER',
    participantId,
    descriptorVersion: 1n,
    endpoints: [
      {
        endpointKind: 'SERVICE_ENDPOINT_KIND_NEXUS_GRPC',
        uri,
        protocolVersion: 'v1',
        ...(tlsPubkeyHash !== undefined ? { tlsPubkeyHash } : {}),
      },
    ],
    descriptorHash: `0x${'aa'.repeat(32)}`,
    updatedHeight: 1n,
  };
}

function makeStubHub(activeBuilders: readonly string[], refs: Record<string, ServiceDescriptorRef>): HubReader {
  const snapshot: BuilderSetSnapshot = {
    builderSetId: 'builder-set-1',
    builderSetVersion: 1n,
    effectiveHeight: 1n,
    builders: activeBuilders.join(','),
    setHash: `0x${'11'.repeat(32)}`,
  };
  return {
    async getActiveBuilderSet() {
      return snapshot;
    },
    async getServiceDescriptor(id: string) {
      const found = refs[id];
      if (!found) throw new Error(`missing descriptor for ${id}`);
      return found;
    },
  } as unknown as HubReader;
}

describe('builder endpoint address and TLS pin policy', () => {
  let server: HttpsServer;
  let port = 0;
  let tcpConnections = 0;

  beforeAll(async () => {
    server = createHttpsServer({ cert: CERT, key: KEY }, (_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end('{"ok":true}');
    });
    server.on('connection', () => {
      tcpConnections += 1;
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    port = (server.address() as AddressInfo).port;
  });

  afterAll(async () => {
    server.closeAllConnections?.();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it('resolveBuilderEndpoints enforces public unicast address validation by default and supports allowPrivateAddresses opt-in', async () => {
    const builders = ['b-loopback', 'b-private', 'b-linklocal', 'b-ula', 'b-localhost', 'b-public'] as const;
    const hub = makeStubHub(builders, {
      'b-loopback': makeDescriptor('b-loopback', 'https://127.0.0.1:8443', EXPECTED_HASH),
      'b-private': makeDescriptor('b-private', 'https://10.0.0.12:8443', EXPECTED_HASH),
      'b-linklocal': makeDescriptor('b-linklocal', 'https://169.254.169.254:8443', EXPECTED_HASH),
      'b-ula': makeDescriptor('b-ula', 'https://[fd00:ec2::254]:8443', EXPECTED_HASH),
      'b-localhost': makeDescriptor('b-localhost', 'https://localhost:8443', EXPECTED_HASH),
      'b-public': makeDescriptor('b-public', 'https://93.184.216.34:8443', EXPECTED_HASH),
    });

    const defaultRes = await resolveBuilderEndpoints(hub);
    expect(defaultRes.endpoints.map((e) => e.builderAddress)).toEqual(['b-public']);
    expect(defaultRes.errors.map((e) => e.builderAddress)).toEqual([
      'b-loopback',
      'b-private',
      'b-linklocal',
      'b-ula',
      'b-localhost',
    ]);

    const localOptIn = await resolveBuilderEndpoints(hub, {
      allowPrivateAddresses: true,
    });
    expect(localOptIn.errors).toHaveLength(0);
    expect(localOptIn.endpoints.map((e) => e.builderAddress)).toEqual([...builders]);
  });

  it('resolveBuilderEndpoints validates all DNS-resolved IP addresses against isPublicAddress', async () => {
    const builders = ['b-dns-public', 'b-dns-loopback', 'b-dns-linklocal', 'b-dns-mixed'] as const;
    const hub = makeStubHub(builders, {
      'b-dns-public': makeDescriptor('b-dns-public', 'https://public.builder.example:8443', EXPECTED_HASH),
      'b-dns-loopback': makeDescriptor('b-dns-loopback', 'https://loopback.builder.example:8443', EXPECTED_HASH),
      'b-dns-linklocal': makeDescriptor('b-dns-linklocal', 'https://linklocal.builder.example:8443', EXPECTED_HASH),
      'b-dns-mixed': makeDescriptor('b-dns-mixed', 'https://mixed.builder.example:8443', EXPECTED_HASH),
    });
    const table: Record<string, readonly string[]> = {
      'public.builder.example': ['93.184.216.34'],
      'loopback.builder.example': ['127.0.0.1'],
      'linklocal.builder.example': ['169.254.169.254'],
      'mixed.builder.example': ['93.184.216.34', '192.168.1.10'],
    };

    const res = await resolveBuilderEndpoints(hub, {
      resolve: async (host: string) => table[host] ?? [],
    });
    expect(res.endpoints.map((e) => e.builderAddress)).toEqual(['b-dns-public']);
    expect(res.errors.map((e) => e.builderAddress)).toEqual(['b-dns-loopback', 'b-dns-linklocal', 'b-dns-mixed']);
  });

  it('resolveBuilderEndpoints rejects discovered https endpoints without tls_pubkey_hash unless allowUnpinnedBuilderTls is set and strict mode is off', async () => {
    const hub = makeStubHub(['b-pinned', 'b-unpinned'], {
      'b-pinned': makeDescriptor('b-pinned', 'https://93.184.216.34:8443', EXPECTED_HASH),
      'b-unpinned': makeDescriptor('b-unpinned', 'https://1.1.1.1:8443', ''),
    });

    const byDefault = await resolveBuilderEndpoints(hub);
    expect(byDefault.endpoints.map((e) => e.builderAddress)).toEqual(['b-pinned']);
    expect(byDefault.errors).toHaveLength(1);
    expect(byDefault.errors[0]?.builderAddress).toBe('b-unpinned');
    expect(byDefault.errors[0]?.error).toMatchObject({ code: 'NEXUS_TLS_PUBKEY_HASH_REQUIRED' });

    const optIn = await resolveBuilderEndpoints(hub, { allowUnpinnedBuilderTls: true });
    expect(optIn.errors).toHaveLength(0);
    expect(optIn.endpoints.map((e) => e.builderAddress)).toEqual(['b-pinned', 'b-unpinned']);

    const strictOption = await resolveBuilderEndpoints(hub, {
      allowUnpinnedBuilderTls: true,
      strictTlsPinning: true,
    });
    expect(strictOption.endpoints.map((e) => e.builderAddress)).toEqual(['b-pinned']);
    expect(strictOption.errors[0]?.error).toMatchObject({ code: 'NEXUS_TLS_PUBKEY_HASH_REQUIRED' });

    const prevEnv = process.env.NEXUS_TLS_PUBKEY_HASH_REQUIRED;
    process.env.NEXUS_TLS_PUBKEY_HASH_REQUIRED = '1';
    try {
      const strictEnv = await resolveBuilderEndpoints(hub, { allowUnpinnedBuilderTls: true });
      expect(strictEnv.endpoints.map((e) => e.builderAddress)).toEqual(['b-pinned']);
      expect(strictEnv.errors[0]?.error).toMatchObject({ code: 'NEXUS_TLS_PUBKEY_HASH_REQUIRED' });
    } finally {
      if (prevEnv === undefined) delete process.env.NEXUS_TLS_PUBKEY_HASH_REQUIRED;
      else process.env.NEXUS_TLS_PUBKEY_HASH_REQUIRED = prevEnv;
    }
  });

  it('nexusTransportOptions and nexusIngressTransport reject non-public literals and non-public DNS targets before opening a socket', async () => {
    for (const uri of [
      `https://127.0.0.1:${port}`,
      'https://10.0.0.1:8443',
      'https://169.254.169.254:8443',
      'https://[::1]:8443',
      'https://localhost:8443',
    ]) {
      expect(() => nexusTransportOptions(uri, EXPECTED_HASH)).toThrow(
        expect.objectContaining({ code: 'NEXUS_ENDPOINT_ADDRESS_FORBIDDEN' }),
      );
    }

    const beforeBlocked = tcpConnections;
    const blockedClient = new IngressClient(
      nexusIngressTransport(`https://builder-local.example:${port}`, EXPECTED_HASH, {
        shareConnections: false,
        resolve: async () => ['127.0.0.1'],
      }),
    );
    let blockedErr: unknown;
    try {
      await blockedClient.getTaskStatus('sess', 'task');
    } catch (err) {
      blockedErr = err;
    }
    expect(blockedErr).toMatchObject({
      code: 'NEXUS_TRANSPORT_FAILED',
      retriable: false,
    });
    expect(isEndpointAddressForbidden(blockedErr)).toBe(true);
    expect(tcpConnections).toBe(beforeBlocked);

    const allowedClient = new IngressClient(
      nexusIngressTransport(`https://builder-local.example:${port}`, EXPECTED_HASH, {
        shareConnections: false,
        allowPrivateAddresses: true,
        resolve: async () => ['127.0.0.1'],
      }),
    );
    await allowedClient.getTaskStatus('sess', 'task').catch(() => undefined);
    expect(tcpConnections).toBeGreaterThan(beforeBlocked);
  });

  it('nexusTransportOptions enforces unpinned https rejection by default and forces rejection under strict options or NEXUS_TLS_PUBKEY_HASH_REQUIRED=1', () => {
    expect(() => nexusTransportOptions('https://93.184.216.34:8443', '')).toThrow(
      expect.objectContaining({ code: 'NEXUS_TLS_PUBKEY_HASH_REQUIRED' }),
    );

    const allowed = nexusTransportOptions('https://93.184.216.34:8443', '', {
      allowUnpinnedBuilderTls: true,
    });
    expect(allowed.baseUrl).toBe('https://93.184.216.34:8443');

    expect(() =>
      nexusTransportOptions('https://93.184.216.34:8443', '', {
        allowUnpinnedBuilderTls: true,
        strictTlsPinning: true,
      }),
    ).toThrow(expect.objectContaining({ code: 'NEXUS_TLS_PUBKEY_HASH_REQUIRED' }));

    const prevEnv = process.env.NEXUS_TLS_PUBKEY_HASH_REQUIRED;
    process.env.NEXUS_TLS_PUBKEY_HASH_REQUIRED = '1';
    try {
      expect(() =>
        nexusTransportOptions('https://93.184.216.34:8443', '', {
          unpinnedHttps: 'certificate-authority',
        }),
      ).toThrow(expect.objectContaining({ code: 'NEXUS_TLS_PUBKEY_HASH_REQUIRED' }));
      expect(() =>
        nexusTransportOptions('https://93.184.216.34:8443', '', {
          allowUnpinnedBuilderTls: true,
        }),
      ).toThrow(expect.objectContaining({ code: 'NEXUS_TLS_PUBKEY_HASH_REQUIRED' }));
    } finally {
      if (prevEnv === undefined) delete process.env.NEXUS_TLS_PUBKEY_HASH_REQUIRED;
      else process.env.NEXUS_TLS_PUBKEY_HASH_REQUIRED = prevEnv;
    }
  });

  it('TRUEOPEN_ALLOW_PRIVATE_ADDRESSES=1 enables local loopback development but never overrides allowPrivateAddresses: false or strict TLS pinning', async () => {
    const hub = makeStubHub(['b-loopback', 'b-public'], {
      'b-loopback': makeDescriptor('b-loopback', `https://127.0.0.1:${port}`, EXPECTED_HASH),
      'b-public': makeDescriptor('b-public', 'https://93.184.216.34:8443', EXPECTED_HASH),
    });

    const prevAllow = process.env.TRUEOPEN_ALLOW_PRIVATE_ADDRESSES;
    const prevStrict = process.env.NEXUS_TLS_PUBKEY_HASH_REQUIRED;
    process.env.TRUEOPEN_ALLOW_PRIVATE_ADDRESSES = '1';
    delete process.env.NEXUS_TLS_PUBKEY_HASH_REQUIRED;
    try {
      // 1. Implicit local dev opt-in via TRUEOPEN_ALLOW_PRIVATE_ADDRESSES=1 succeeds when option is omitted.
      const envAllowed = await resolveBuilderEndpoints(hub);
      expect(envAllowed.errors).toHaveLength(0);
      expect(envAllowed.endpoints.map((e) => e.builderAddress)).toEqual(['b-loopback', 'b-public']);
      expect(nexusTransportOptions(`https://127.0.0.1:${port}`, EXPECTED_HASH).baseUrl).toBe(
        `https://127.0.0.1:${port}`,
      );

      // 2. Explicit allowPrivateAddresses: false in caller code is never overridden by TRUEOPEN_ALLOW_PRIVATE_ADDRESSES=1.
      const explicitFalseDiscovery = await resolveBuilderEndpoints(hub, {
        allowPrivateAddresses: false,
      });
      expect(explicitFalseDiscovery.endpoints.map((e) => e.builderAddress)).toEqual(['b-public']);
      expect(explicitFalseDiscovery.errors[0]?.error).toMatchObject({
        code: 'NEXUS_ENDPOINT_ADDRESS_FORBIDDEN',
      });
      expect(() =>
        nexusTransportOptions(`https://127.0.0.1:${port}`, EXPECTED_HASH, {
          allowPrivateAddresses: false,
        }),
      ).toThrow(expect.objectContaining({ code: 'NEXUS_ENDPOINT_ADDRESS_FORBIDDEN' }));

      // 3. strictTlsPinning: true unconditionally forbids private/loopback addresses even when TRUEOPEN_ALLOW_PRIVATE_ADDRESSES=1 (or allowPrivateAddresses: true) is set.
      const strictOptDiscovery = await resolveBuilderEndpoints(hub, {
        strictTlsPinning: true,
        allowPrivateAddresses: true,
      });
      expect(strictOptDiscovery.endpoints.map((e) => e.builderAddress)).toEqual(['b-public']);
      expect(strictOptDiscovery.errors[0]?.error).toMatchObject({
        code: 'NEXUS_ENDPOINT_ADDRESS_FORBIDDEN',
      });
      expect(() =>
        nexusTransportOptions(`https://127.0.0.1:${port}`, EXPECTED_HASH, {
          strictTlsPinning: true,
        }),
      ).toThrow(expect.objectContaining({ code: 'NEXUS_ENDPOINT_ADDRESS_FORBIDDEN' }));
      expect(() =>
        nexusTransportOptions(`https://127.0.0.1:${port}`, EXPECTED_HASH, {
          strictTlsPinning: true,
          allowPrivateAddresses: true,
        }),
      ).toThrow(expect.objectContaining({ code: 'NEXUS_ENDPOINT_ADDRESS_FORBIDDEN' }));

      // 4. NEXUS_TLS_PUBKEY_HASH_REQUIRED=1 unconditionally forbids private/loopback addresses even when TRUEOPEN_ALLOW_PRIVATE_ADDRESSES=1 is active.
      process.env.NEXUS_TLS_PUBKEY_HASH_REQUIRED = '1';
      const strictEnvDiscovery = await resolveBuilderEndpoints(hub, {
        allowPrivateAddresses: true,
      });
      expect(strictEnvDiscovery.endpoints.map((e) => e.builderAddress)).toEqual(['b-public']);
      expect(strictEnvDiscovery.errors[0]?.error).toMatchObject({
        code: 'NEXUS_ENDPOINT_ADDRESS_FORBIDDEN',
      });
      expect(() => nexusTransportOptions(`https://127.0.0.1:${port}`, EXPECTED_HASH)).toThrow(
        expect.objectContaining({ code: 'NEXUS_ENDPOINT_ADDRESS_FORBIDDEN' }),
      );
      expect(() =>
        nexusTransportOptions(`https://127.0.0.1:${port}`, EXPECTED_HASH, {
          allowPrivateAddresses: true,
        }),
      ).toThrow(expect.objectContaining({ code: 'NEXUS_ENDPOINT_ADDRESS_FORBIDDEN' }));
    } finally {
      if (prevAllow === undefined) delete process.env.TRUEOPEN_ALLOW_PRIVATE_ADDRESSES;
      else process.env.TRUEOPEN_ALLOW_PRIVATE_ADDRESSES = prevAllow;
      if (prevStrict === undefined) delete process.env.NEXUS_TLS_PUBKEY_HASH_REQUIRED;
      else process.env.NEXUS_TLS_PUBKEY_HASH_REQUIRED = prevStrict;
    }
  });
});
